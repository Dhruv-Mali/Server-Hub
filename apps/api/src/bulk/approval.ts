import crypto from 'node:crypto';

export type BulkOperationType =
  'command' | 'package_install' | 'system_updates' | 'service_restart';

export interface CanonicalBulkOperationSpec {
  operationType: BulkOperationType;
  command?: string;
  interpreter?: 'bash' | 'sh' | 'python3';
  scriptId?: string;
  variables?: Record<string, string>;
  packages?: string[];
  serviceName?: string;
  timeoutSeconds?: number;
}

export interface BulkApprovalClaims {
  jti: string;
  tenantId: string;
  userId: string;
  operationHash: string;
  targetServerIds: string[];
  exp: number;
}

function stableStringify(value: unknown): string {
  if (value === null || typeof value !== 'object') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((v) => stableStringify(v)).join(',')}]`;
  }
  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj).sort();
  return `{${keys
    .filter((k) => obj[k] !== undefined)
    .map((k) => `${JSON.stringify(k)}:${stableStringify(obj[k])}`)
    .join(',')}}`;
}

export function normalizeTargetServerIds(ids: string[]): string[] {
  return [...new Set(ids)].sort();
}

export function computeBulkOperationHash(
  spec: CanonicalBulkOperationSpec,
  targetServerIds: string[],
): string {
  const sortedTargets = normalizeTargetServerIds(targetServerIds);
  const canonical = stableStringify({ spec, targetServerIds: sortedTargets });
  return crypto.createHash('sha256').update(canonical, 'utf8').digest('hex');
}

export function signBulkApprovalToken(claims: BulkApprovalClaims, secret: string): string {
  const payloadB64 = Buffer.from(JSON.stringify(claims), 'utf8').toString('base64url');
  const sig = crypto.createHmac('sha256', secret).update(payloadB64, 'utf8').digest('base64url');
  return `bulk_appr.${payloadB64}.${sig}`;
}

export function verifyBulkApprovalToken(
  token: string,
  expected: {
    tenantId: string;
    userId: string;
    operationHash: string;
    targetServerIds: string[];
  },
  secret: string,
): { ok: true; claims: BulkApprovalClaims } | { ok: false; code: string; error: string } {
  const parts = token.split('.');
  if (parts.length !== 3 || parts[0] !== 'bulk_appr' || !parts[1] || !parts[2]) {
    return {
      ok: false,
      code: 'invalid_approval_token',
      error: 'Malformed bulk approval token',
    };
  }

  const expectedSig = crypto
    .createHmac('sha256', secret)
    .update(parts[1], 'utf8')
    .digest('base64url');

  const actualBuf = Buffer.from(parts[2], 'utf8');
  const expectedBuf = Buffer.from(expectedSig, 'utf8');
  if (actualBuf.length !== expectedBuf.length || !crypto.timingSafeEqual(actualBuf, expectedBuf)) {
    return {
      ok: false,
      code: 'invalid_approval_token',
      error: 'Invalid bulk approval token signature',
    };
  }

  let claims: BulkApprovalClaims;
  try {
    claims = JSON.parse(Buffer.from(parts[1], 'base64url').toString('utf8')) as BulkApprovalClaims;
  } catch {
    return {
      ok: false,
      code: 'invalid_approval_token',
      error: 'Unreadable bulk approval token payload',
    };
  }

  if (!claims.jti || !claims.tenantId || !claims.userId || !claims.operationHash || !claims.exp) {
    return {
      ok: false,
      code: 'invalid_approval_token',
      error: 'Incomplete bulk approval token claims',
    };
  }

  if (Date.now() > claims.exp) {
    return {
      ok: false,
      code: 'expired_approval_token',
      error: 'Bulk approval token has expired; run POST /bulk/preview again',
    };
  }

  if (claims.tenantId !== expected.tenantId || claims.userId !== expected.userId) {
    return {
      ok: false,
      code: 'invalid_approval_token',
      error: 'Approval token belongs to a different user or tenant',
    };
  }

  const claimedTargets = normalizeTargetServerIds(claims.targetServerIds ?? []);
  const requestedTargets = normalizeTargetServerIds(expected.targetServerIds);
  if (
    claimedTargets.length !== requestedTargets.length ||
    claimedTargets.some((id, idx) => id !== requestedTargets[idx])
  ) {
    return {
      ok: false,
      code: 'approval_target_mismatch',
      error: 'Target server list changed since approval preview; generate a new preview',
    };
  }

  if (claims.operationHash !== expected.operationHash) {
    return {
      ok: false,
      code: 'approval_operation_mismatch',
      error: 'Bulk operation parameters changed since approval preview; generate a new preview',
    };
  }

  return { ok: true, claims };
}
