import path from 'node:path';

export class InvalidPathError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'InvalidPathError';
  }
}

export function normalizeRemotePath(rawPath: string): string {
  if (typeof rawPath !== 'string') {
    throw new InvalidPathError('Path must be a string');
  }
  const trimmed = rawPath.trim();
  if (!trimmed) {
    throw new InvalidPathError('Path is required');
  }
  // eslint-disable-next-line no-control-regex
  if (/[\x00-\x1f]/.test(trimmed)) {
    throw new InvalidPathError('Path contains invalid control characters');
  }
  if (trimmed.includes('\\')) {
    throw new InvalidPathError('Backslashes are not allowed in remote POSIX paths');
  }

  const segments = trimmed.split('/');
  for (const seg of segments) {
    if (seg === '..' || seg === '.') {
      throw new InvalidPathError('Relative traversal segments (. or ..) are not allowed');
    }
  }

  if (!trimmed.startsWith('/')) {
    throw new InvalidPathError('Path must be absolute');
  }

  const normalized = path.posix.normalize(trimmed).replace(/\/+$/, '') || '/';
  return normalized;
}

export function validateFileName(name: string): string {
  if (typeof name !== 'string') {
    throw new InvalidPathError('Filename must be a string');
  }
  const trimmed = name.trim();
  if (!trimmed || trimmed === '.' || trimmed === '..') {
    throw new InvalidPathError('Invalid filename');
  }
  // eslint-disable-next-line no-control-regex
  if (/[\x00-\x1f]/.test(trimmed) || trimmed.includes('/') || trimmed.includes('\\')) {
    throw new InvalidPathError('Filename contains forbidden characters');
  }
  return trimmed;
}

export function joinRemotePath(dirPath: string, childName: string): string {
  const dir = normalizeRemotePath(dirPath);
  const name = validateFileName(childName);
  return dir === '/' ? `/${name}` : `${dir}/${name}`;
}
