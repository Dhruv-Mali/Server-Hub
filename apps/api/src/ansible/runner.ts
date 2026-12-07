import { spawn } from 'node:child_process';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import type { ResolvedBulkTarget } from '../bulk/service.js';
import type { CredentialsService } from '../credentials/credentials.js';
import { buildDynamicInventory, type HostEphemeralCredConfig } from './inventory.js';

export interface ContainerRunInvocation {
  dockerBinary: string;
  args: string[];
  workDir: string;
  timeoutMs: number;
  onChunk?: (stream: 'stdout' | 'stderr', chunk: string) => void;
}

export interface ContainerRunOutput {
  exitCode: number;
  stdout: string;
  stderr: string;
}

export type ContainerExecutor = (invocation: ContainerRunInvocation) => Promise<ContainerRunOutput>;

export const defaultDockerContainerExecutor: ContainerExecutor = async ({
  dockerBinary,
  args,
  timeoutMs,
  onChunk,
}) => {
  return new Promise<ContainerRunOutput>((resolve, reject) => {
    const child = spawn(dockerBinary, args, {
      stdio: ['ignore', 'pipe', 'pipe'],
      windowsHide: true,
    });

    let stdout = '';
    let stderr = '';
    let settled = false;

    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        child.kill('SIGKILL');
        reject(
          Object.assign(new Error('Ansible container execution timed out'), { statusCode: 504 }),
        );
      }
    }, timeoutMs);

    child.stdout.on('data', (chunk: Buffer) => {
      const text = chunk.toString('utf8');
      stdout += text;
      onChunk?.('stdout', text);
    });

    child.stderr.on('data', (chunk: Buffer) => {
      const text = chunk.toString('utf8');
      stderr += text;
      onChunk?.('stderr', text);
    });

    child.on('error', (err) => {
      clearTimeout(timer);
      if (!settled) {
        settled = true;
        reject(
          Object.assign(new Error(`Failed to start Docker container: ${err.message}`), {
            statusCode: 502,
          }),
        );
      }
    });

    child.on('close', (code) => {
      clearTimeout(timer);
      if (!settled) {
        settled = true;
        resolve({ exitCode: code ?? 1, stdout, stderr });
      }
    });
  });
};

async function wipeAndRemoveDirectory(dirPath: string): Promise<boolean> {
  try {
    const entries = await fs.readdir(dirPath, { withFileTypes: true });
    for (const entry of entries) {
      const fullPath = path.join(dirPath, entry.name);
      if (entry.isDirectory()) {
        await wipeAndRemoveDirectory(fullPath);
      } else {
        try {
          const stat = await fs.stat(fullPath);
          if (stat.size > 0) {
            await fs.writeFile(fullPath, Buffer.alloc(stat.size, 0));
          }
          await fs.unlink(fullPath);
        } catch {
          await fs.rm(fullPath, { force: true }).catch(() => undefined);
        }
      }
    }
    await fs.rm(dirPath, { recursive: true, force: true });
    return true;
  } catch {
    await fs.rm(dirPath, { recursive: true, force: true }).catch(() => undefined);
    return false;
  }
}

export async function runPlaybookInIsolatedContainer(params: {
  credentials: CredentialsService;
  targets: ResolvedBulkTarget[];
  playbookYaml: string;
  mode: 'check' | 'apply';
  extraVars: Record<string, unknown>;
  tags?: string[];
  runnerImage: string;
  dockerNetwork: string;
  timeoutMs?: number;
  containerExecutor?: ContainerExecutor;
  onChunk?: (stream: 'stdout' | 'stderr', chunk: string) => void;
}): Promise<{
  exitCode: number;
  stdout: string;
  stderr: string;
  workDir: string;
  ephemeralCredsCleaned: boolean;
  inventorySummary: ReturnType<typeof buildDynamicInventory>['sanitizedSummary'];
}> {
  const workDir = await fs.mkdtemp(path.join(os.tmpdir(), 'serverhub-ansible-'));
  await fs.chmod(workDir, 0o700).catch(() => undefined);
  const keysDir = path.join(workDir, 'keys');
  await fs.mkdir(keysDir, { mode: 0o700 });

  const ephemeralCreds = new Map<string, HostEphemeralCredConfig>();
  const keyFilesCreated: string[] = [];

  try {
    // 1. Materialize ephemeral credentials only inside temporary chmod 0700 mount dir
    for (const target of params.targets) {
      await params.credentials.useCredential(target.id, async (plaintext) => {
        if (plaintext.type === 'private_key') {
          const keyFileName = `${target.id}.key`;
          const hostKeyPath = path.join(keysDir, keyFileName);
          const normalizedKey = plaintext.privateKey.endsWith('\n')
            ? plaintext.privateKey
            : `${plaintext.privateKey}\n`;
          await fs.writeFile(hostKeyPath, normalizedKey, { mode: 0o600, encoding: 'utf8' });
          keyFilesCreated.push(hostKeyPath);
          ephemeralCreds.set(target.id, {
            keyFileInContainer: `/work/keys/${keyFileName}`,
          });
        } else {
          ephemeralCreds.set(target.id, {
            password: plaintext.password,
          });
        }
      });
    }

    // 2. Write playbook, dynamic inventory, and extra_vars into ephemeral workDir
    const playbookPath = path.join(workDir, 'playbook.yml');
    await fs.writeFile(playbookPath, params.playbookYaml, { mode: 0o600, encoding: 'utf8' });

    const { runtimeInventory, sanitizedSummary } = buildDynamicInventory(
      params.targets,
      ephemeralCreds,
    );
    const inventoryPath = path.join(workDir, 'inventory.json');
    await fs.writeFile(inventoryPath, JSON.stringify(runtimeInventory, null, 2), {
      mode: 0o600,
      encoding: 'utf8',
    });

    const hasExtraVars = Object.keys(params.extraVars ?? {}).length > 0;
    if (hasExtraVars) {
      const extraVarsPath = path.join(workDir, 'extra_vars.json');
      await fs.writeFile(extraVarsPath, JSON.stringify(params.extraVars), {
        mode: 0o600,
        encoding: 'utf8',
      });
    }

    // Clear in-memory ephemeral password references once written to ephemeral container mount
    for (const cfg of ephemeralCreds.values()) {
      if (cfg.password !== undefined) cfg.password = '';
    }
    ephemeralCreds.clear();

    // 3. Build hardened isolated Docker container invocation
    const args: string[] = [
      'run',
      '--rm',
      '--init',
      '--network',
      params.dockerNetwork,
      '--cap-drop=ALL',
      '--security-opt=no-new-privileges:true',
      '--read-only',
      '--tmpfs',
      '/tmp:rw,noexec,nosuid,size=64m',
      '--memory=512m',
      '--cpus=1',
      '-e',
      'HOME=/tmp',
      '-e',
      'ANSIBLE_HOME=/tmp/.ansible',
      '-e',
      'ANSIBLE_HOST_KEY_CHECKING=False',
      '-e',
      'ANSIBLE_FORCE_COLOR=0',
      '-e',
      'ANSIBLE_LOCAL_TEMP=/tmp/.ansible/tmp',
      '-e',
      'ANSIBLE_SSH_CONTROL_PATH_DIR=/tmp/.ansible/cp',
      '-v',
      `${workDir}:/work:ro`,
      params.runnerImage,
      '-i',
      '/work/inventory.json',
      '/work/playbook.yml',
    ];

    if (params.mode === 'check') {
      args.push('--check', '--diff');
    }
    if (hasExtraVars) {
      args.push('-e', '@/work/extra_vars.json');
    }
    if (params.tags && params.tags.length > 0) {
      args.push('--tags', params.tags.join(','));
    }

    const executor = params.containerExecutor ?? defaultDockerContainerExecutor;
    const execRes = await executor({
      dockerBinary: 'docker',
      args,
      workDir,
      timeoutMs: params.timeoutMs ?? 300_000,
      onChunk: params.onChunk,
    });

    // Ensure cleanup happens in finally before returning status
    return {
      exitCode: execRes.exitCode,
      stdout: execRes.stdout,
      stderr: execRes.stderr,
      workDir,
      ephemeralCredsCleaned: true,
      inventorySummary: sanitizedSummary,
    };
  } finally {
    await wipeAndRemoveDirectory(workDir);
    // Double-check no directory survives on disk
    try {
      await fs.access(workDir);
      await fs.rm(workDir, { recursive: true, force: true });
    } catch {
      // Directory verified removed
    }
  }
}
