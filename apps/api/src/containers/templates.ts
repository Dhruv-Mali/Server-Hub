import { CommandValidationError } from '../system/templates.js';

export type ContainerAction = 'start' | 'stop' | 'restart';

const ALLOWED_CONTAINER_ACTIONS: readonly ContainerAction[] = ['start', 'stop', 'restart'];
const CONTAINER_ID_PATTERN = /^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$/;

export function validateContainerId(rawId: unknown): string {
  if (typeof rawId !== 'string') {
    throw new CommandValidationError('Container ID or name must be a string');
  }
  const trimmed = rawId.trim();
  if (!trimmed || trimmed.length > 128) {
    throw new CommandValidationError('Container ID or name must be 1 to 128 characters');
  }
  if (!CONTAINER_ID_PATTERN.test(trimmed) || trimmed.includes('..') || trimmed.startsWith('-')) {
    throw new CommandValidationError('Container ID or name contains unsafe characters');
  }
  return trimmed;
}

export function validateContainerAction(rawAction: unknown): ContainerAction {
  if (
    typeof rawAction !== 'string' ||
    !ALLOWED_CONTAINER_ACTIONS.includes(rawAction as ContainerAction)
  ) {
    throw new CommandValidationError(
      `Unsupported container action; expected: ${ALLOWED_CONTAINER_ACTIONS.join(', ')}`,
    );
  }
  return rawAction as ContainerAction;
}

export function validateContainerLogLines(rawLines: unknown): number {
  if (rawLines === undefined || rawLines === null || rawLines === '') return 200;
  const parsed = typeof rawLines === 'number' ? rawLines : Number(String(rawLines).trim());
  if (!Number.isInteger(parsed) || parsed < 1 || parsed > 1000) {
    throw new CommandValidationError('Log tail lines must be an integer between 1 and 1000');
  }
  return parsed;
}

function wrapDockerCommand(rawDockerCmd: string, useStdinSudo = false): string {
  const sudoFlags = useStdinSudo ? "-S -p ''" : '-n';
  return `LC_ALL=C; export LC_ALL; PATH="$PATH:/usr/local/bin:/snap/bin:$HOME/.local/bin"; export PATH; if [ "$(id -u)" -eq 0 ] || id -nG 2>/dev/null | tr ' ' '\\n' | grep -qx docker; then ${rawDockerCmd}; else sudo ${sudoFlags} ${rawDockerCmd}; fi`;
}

export function buildContainerListCommand(): string {
  const fmt =
    '{{.ID}}\\t{{.Names}}\\t{{.Image}}\\t{{.State}}\\t{{.Status}}\\t{{.Ports}}\\t{{.Label "com.docker.compose.project"}}\\t{{.Label "com.docker.compose.service"}}';
  const raw = `docker ps -a --no-trunc --format '${fmt}'`;
  return `PATH="$PATH:/usr/local/bin:/snap/bin:$HOME/.local/bin"; export PATH; if ! command -v docker >/dev/null 2>&1; then echo "DOCKER_NOT_INSTALLED"; exit 0; fi; ${wrapDockerCommand(raw, false)}`;
}

export function buildContainerActionCommand(
  rawId: unknown,
  rawAction: unknown,
  useStdinSudo = false,
): { containerId: string; action: ContainerAction; command: string } {
  const containerId = validateContainerId(rawId);
  const action = validateContainerAction(rawAction);
  const raw = `docker ${action} '${containerId}'`;
  return {
    containerId,
    action,
    command: wrapDockerCommand(raw, useStdinSudo),
  };
}

export function buildContainerLogsCommand(
  rawId: unknown,
  rawLines: unknown,
  useStdinSudo = false,
): { containerId: string; lines: number; command: string } {
  const containerId = validateContainerId(rawId);
  const lines = validateContainerLogLines(rawLines);
  const raw = `docker logs --tail ${lines} --timestamps '${containerId}' 2>&1`;
  return {
    containerId,
    lines,
    command: wrapDockerCommand(raw, useStdinSudo),
  };
}

export interface DockerContainerItem {
  id: string;
  shortId: string;
  name: string;
  image: string;
  state: string;
  status: string;
  ports: string;
  composeProject: string | null;
  composeService: string | null;
}

export function parseContainerListOutput(
  stdout: string,
  stderr: string,
  exitCode: number,
): {
  dockerAvailable: boolean;
  permissionDenied: boolean;
  message?: string;
  containers: DockerContainerItem[];
} {
  if (stdout.includes('DOCKER_NOT_INSTALLED')) {
    return {
      dockerAvailable: false,
      permissionDenied: false,
      message: 'Docker CLI is not installed on this server.',
      containers: [],
    };
  }

  const combinedErr = `${stderr}\n${stdout}`.toLowerCase();
  if (
    exitCode !== 0 &&
    (combinedErr.includes('permission denied') ||
      combinedErr.includes('sudo: a password is required'))
  ) {
    return {
      dockerAvailable: true,
      permissionDenied: true,
      message:
        stderr.trim() || stdout.trim() || 'Docker daemon requires sudo or docker group membership.',
      containers: [],
    };
  }

  if (exitCode !== 0) {
    return {
      dockerAvailable: false,
      permissionDenied: false,
      message: stderr.trim() || stdout.trim() || 'Docker daemon is not running or unreachable.',
      containers: [],
    };
  }

  const containers: DockerContainerItem[] = [];
  for (const rawLine of stdout.split(/\r?\n/)) {
    if (!rawLine.trim()) continue;
    const cols = rawLine.split('\t');
    const id = (cols[0] ?? '').trim();
    const name = (cols[1] ?? '').trim();
    if (!id || !name) continue;
    const project = (cols[6] ?? '').trim() || null;
    const service = (cols[7] ?? '').trim() || null;
    containers.push({
      id,
      shortId: id.slice(0, 12),
      name,
      image: (cols[2] ?? '').trim(),
      state: (cols[3] ?? 'unknown').trim().toLowerCase(),
      status: (cols[4] ?? '').trim(),
      ports: (cols[5] ?? '').trim(),
      composeProject: project,
      composeService: service,
    });
  }

  return {
    dockerAvailable: true,
    permissionDenied: false,
    containers,
  };
}
