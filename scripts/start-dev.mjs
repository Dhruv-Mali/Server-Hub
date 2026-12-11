import { spawn, spawnSync } from 'node:child_process';
import { copyFileSync, existsSync } from 'node:fs';
import path from 'node:path';
import readline from 'node:readline';

const rootDir = process.cwd();
const isWin = process.platform === 'win32';
const pnpmBin = isWin ? 'pnpm.cmd' : 'pnpm';

function runStep(label, command, args) {
  console.log(`\n[start] ${label}...`);
  const result = spawnSync(command, args, {
    cwd: rootDir,
    stdio: 'inherit',
    shell: isWin && command.endsWith('.cmd'),
  });
  if (result.error) {
    throw result.error;
  }
  if (result.status !== 0) {
    process.exit(result.status ?? 1);
  }
}

function pipePrefixed(stream, prefix, target) {
  if (!stream) return;
  const rl = readline.createInterface({ input: stream, crlfDelay: Infinity });
  rl.on('line', (line) => {
    target.write(`${prefix} ${line}\n`);
  });
}

const envPath = path.join(rootDir, '.env');
const envExamplePath = path.join(rootDir, '.env.example');
if (!existsSync(envPath) && existsSync(envExamplePath)) {
  copyFileSync(envExamplePath, envPath);
  console.log('[start] Created .env from .env.example');
}

runStep('Starting Docker services (postgres, redis, prometheus, vault)', 'docker', [
  'compose',
  'up',
  '-d',
  '--wait',
  'postgres',
  'redis',
  'prometheus',
  'vault',
  'vault-init',
]);

runStep('Building @serverhub/shared', pnpmBin, ['--filter', '@serverhub/shared', 'build']);
runStep('Applying database migrations', 'node', ['prisma/scripts/migrate.mjs', 'up']);

console.log('\n[start] Launching API (:3001), Web (:3000), and Worker in this window...');
console.log('[start] Open http://localhost:3000 once ready. Press Ctrl+C to stop everything.\n');

const services = [
  { name: '[api]   ', filter: '@serverhub/api' },
  { name: '[web]   ', filter: '@serverhub/web' },
  { name: '[worker]', filter: '@serverhub/worker' },
];

const children = [];
let shuttingDown = false;

function stopAll(exitCode = 0) {
  if (shuttingDown) return;
  shuttingDown = true;
  console.log('\n[start] Stopping ServerHub services...');
  for (const child of children) {
    if (child.exitCode !== null || !child.pid) continue;
    if (isWin) {
      spawnSync('taskkill', ['/PID', String(child.pid), '/T', '/F'], { stdio: 'ignore' });
    } else {
      child.kill('SIGTERM');
    }
  }
  process.exit(exitCode);
}

for (const svc of services) {
  const child = spawn(pnpmBin, ['--filter', svc.filter, 'dev'], {
    cwd: rootDir,
    stdio: ['ignore', 'pipe', 'pipe'],
    shell: isWin,
  });
  children.push(child);
  pipePrefixed(child.stdout, svc.name, process.stdout);
  pipePrefixed(child.stderr, svc.name, process.stderr);
  child.on('exit', (code) => {
    if (!shuttingDown && code && code !== 0) {
      console.error(`\n[start] ${svc.filter} exited with code ${code}`);
      stopAll(code);
    }
  });
}

process.on('SIGINT', () => stopAll(0));
process.on('SIGTERM', () => stopAll(0));
