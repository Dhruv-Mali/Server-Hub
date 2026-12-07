import crypto from 'node:crypto';
import { CommandValidationError } from '../system/templates.js';

export type ScriptInterpreter = 'bash' | 'sh' | 'python3';
export type TemplateVariableType = 'string' | 'number' | 'identifier' | 'path' | 'boolean' | 'enum';

export interface TemplateVariableDef {
  name: string;
  label?: string;
  type: TemplateVariableType;
  required?: boolean;
  defaultValue?: string;
  pattern?: string;
  options?: string[];
}

const VAR_NAME_RE = /^[a-zA-Z_][a-zA-Z0-9_]{0,63}$/;
const IDENTIFIER_RE = /^[a-zA-Z0-9][a-zA-Z0-9_.:@-]{0,127}$/;
const NUMBER_RE = /^-?\d+(?:\.\d+)?$/;
// eslint-disable-next-line no-control-regex
const SHELL_DANGEROUS_RE = /[\x00-\x1f\x7f;|&`$<>\\]|\$\(/;

export function extractTemplatePlaceholders(body: string): string[] {
  const names = new Set<string>();
  const rawMatches = body.matchAll(/\{\{([^}]*)\}\}/g);
  for (const m of rawMatches) {
    const inner = (m[1] ?? '').trim();
    if (!VAR_NAME_RE.test(inner)) {
      throw new CommandValidationError(`Invalid template placeholder syntax: "{{${m[1] ?? ''}}}"`);
    }
    names.add(inner);
  }
  return [...names];
}

export function validateTemplateSchema(body: string, variables: TemplateVariableDef[]): void {
  const declared = new Map<string, TemplateVariableDef>();
  for (const v of variables) {
    if (!VAR_NAME_RE.test(v.name)) {
      throw new CommandValidationError(`Invalid variable name: "${v.name}"`);
    }
    if (declared.has(v.name)) {
      throw new CommandValidationError(`Duplicate template variable: "${v.name}"`);
    }
    if (v.type === 'enum' && (!Array.isArray(v.options) || v.options.length === 0)) {
      throw new CommandValidationError(`Enum variable "${v.name}" requires non-empty options`);
    }
    if (v.pattern) {
      try {
        new RegExp(v.pattern);
      } catch {
        throw new CommandValidationError(`Invalid regex pattern on variable "${v.name}"`);
      }
    }
    declared.set(v.name, v);
  }

  const placeholders = extractTemplatePlaceholders(body);
  for (const ph of placeholders) {
    if (!declared.has(ph)) {
      throw new CommandValidationError(`Template uses undeclared variable "{{${ph}}}"`);
    }
  }
}

export function validateVariableValue(def: TemplateVariableDef, rawVal: unknown): string {
  const effective =
    rawVal === undefined || rawVal === null || rawVal === '' ? def.defaultValue : String(rawVal);

  if (effective === undefined || effective === '') {
    if (def.required !== false) {
      throw new CommandValidationError(`Missing required template variable "${def.name}"`);
    }
    return '';
  }

  if (SHELL_DANGEROUS_RE.test(effective)) {
    throw new CommandValidationError(
      `Template variable "${def.name}" contains forbidden control or shell metacharacters`,
    );
  }

  switch (def.type) {
    case 'number':
      if (!NUMBER_RE.test(effective)) {
        throw new CommandValidationError(`Variable "${def.name}" must be numeric`);
      }
      break;
    case 'boolean':
      if (effective !== 'true' && effective !== 'false') {
        throw new CommandValidationError(`Variable "${def.name}" must be "true" or "false"`);
      }
      break;
    case 'identifier':
      if (!IDENTIFIER_RE.test(effective)) {
        throw new CommandValidationError(
          `Variable "${def.name}" must match identifier format (alphanumeric, _, ., :, @, -)`,
        );
      }
      break;
    case 'path':
      if (!effective.startsWith('/') || effective.includes('..') || /\s|['"]/.test(effective)) {
        throw new CommandValidationError(
          `Variable "${def.name}" must be a valid absolute POSIX path without traversal`,
        );
      }
      break;
    case 'enum':
      if (!def.options?.includes(effective)) {
        throw new CommandValidationError(
          `Variable "${def.name}" must be one of: ${(def.options ?? []).join(', ')}`,
        );
      }
      break;
    case 'string':
      if (/['"(){}]/.test(effective)) {
        throw new CommandValidationError(
          `Variable "${def.name}" contains unsafe quote or grouping characters`,
        );
      }
      break;
  }

  if (def.pattern) {
    const regex = new RegExp(def.pattern);
    if (!regex.test(effective)) {
      throw new CommandValidationError(`Variable "${def.name}" does not match required pattern`);
    }
  }

  return effective;
}

export function validateAndRenderTemplate(
  body: string,
  variablesDef: TemplateVariableDef[],
  suppliedValues: Record<string, unknown>,
): { renderedScript: string; resolvedVariables: Record<string, string> } {
  validateTemplateSchema(body, variablesDef);

  const resolvedVariables: Record<string, string> = {};
  for (const def of variablesDef) {
    resolvedVariables[def.name] = validateVariableValue(def, suppliedValues[def.name]);
  }

  const renderedScript = body.replace(/\{\{([^}]+)\}\}/g, (_match, rawName: string) => {
    const name = rawName.trim();
    return resolvedVariables[name] ?? '';
  });

  return { renderedScript, resolvedVariables };
}

export function buildRemoteScriptCommand(
  interpreter: ScriptInterpreter,
  scriptBody: string,
): string {
  let delimiter = `__SH_EOF_${crypto.randomBytes(6).toString('hex')}__`;
  while (scriptBody.includes(delimiter)) {
    delimiter = `__SH_EOF_${crypto.randomBytes(6).toString('hex')}__`;
  }
  const cleanBody = scriptBody.replace(/\r\n/g, '\n');
  const invoker = interpreter === 'python3' ? 'python3 -' : `${interpreter} -s`;
  return `${invoker} <<'${delimiter}'\n${cleanBody}\n${delimiter}`;
}

const CRON_ALIASES: Record<string, string> = {
  '@hourly': '0 * * * *',
  '@daily': '0 0 * * *',
  '@midnight': '0 0 * * *',
  '@weekly': '0 0 * * 0',
  '@monthly': '0 0 1 * *',
  '@yearly': '0 0 1 1 *',
};

function parseCronField(field: string, min: number, max: number): Set<number> {
  const values = new Set<number>();
  for (const part of field.split(',')) {
    const [rangePart, stepStr] = part.split('/');
    if (!rangePart || part.split('/').length > 2) {
      throw new CommandValidationError(`Invalid cron field token: "${part}"`);
    }
    const step = stepStr !== undefined ? Number(stepStr) : 1;
    if (!Number.isInteger(step) || step < 1 || step > max) {
      throw new CommandValidationError(`Invalid cron step: "${stepStr}"`);
    }

    let start = min;
    let end = max;
    if (rangePart !== '*') {
      if (rangePart.includes('-')) {
        const [a, b] = rangePart.split('-').map(Number);
        if (!Number.isInteger(a) || !Number.isInteger(b) || a! < min || b! > max || a! > b!) {
          throw new CommandValidationError(`Invalid cron range: "${rangePart}"`);
        }
        start = a!;
        end = b!;
      } else {
        const single = Number(rangePart);
        if (!Number.isInteger(single) || single < min || single > max) {
          throw new CommandValidationError(
            `Cron value "${rangePart}" out of range [${min}..${max}]`,
          );
        }
        start = single;
        end = stepStr !== undefined ? max : single;
      }
    }

    for (let v = start; v <= end; v += step) {
      values.add(v);
    }
  }
  return values;
}

export function validateCronExpression(rawCron: unknown): {
  expression: string;
  minutes: Set<number>;
  hours: Set<number>;
  daysOfMonth: Set<number>;
  months: Set<number>;
  daysOfWeek: Set<number>;
} {
  if (typeof rawCron !== 'string') {
    throw new CommandValidationError('Cron expression must be a string');
  }
  const trimmed = rawCron.trim();
  // eslint-disable-next-line no-control-regex
  if (!trimmed || /[\x00-\x1f\x7f;|&`$<>\\]/.test(trimmed)) {
    throw new CommandValidationError('Cron expression contains forbidden characters');
  }
  const expanded = CRON_ALIASES[trimmed.toLowerCase()] ?? trimmed;
  const parts = expanded.split(/\s+/);
  if (parts.length !== 5) {
    throw new CommandValidationError(
      'Cron expression must have 5 space-separated fields (min hour dom mon dow) or @hourly/@daily',
    );
  }

  const minutes = parseCronField(parts[0]!, 0, 59);
  const hours = parseCronField(parts[1]!, 0, 23);
  const daysOfMonth = parseCronField(parts[2]!, 1, 31);
  const months = parseCronField(parts[3]!, 1, 12);
  const rawDow = parseCronField(parts[4]!, 0, 7);
  if (rawDow.has(7)) {
    rawDow.delete(7);
    rawDow.add(0);
  }

  return {
    expression: trimmed,
    minutes,
    hours,
    daysOfMonth,
    months,
    daysOfWeek: rawDow,
  };
}

export function computeNextCronRun(cronExpr: string, fromDate = new Date()): Date {
  const parsed = validateCronExpression(cronExpr);
  const candidate = new Date(fromDate.getTime());
  candidate.setUTCSeconds(0, 0);
  candidate.setUTCMinutes(candidate.getUTCMinutes() + 1);

  for (let i = 0; i < 60 * 24 * 32; i += 1) {
    if (
      parsed.minutes.has(candidate.getUTCMinutes()) &&
      parsed.hours.has(candidate.getUTCHours()) &&
      parsed.daysOfMonth.has(candidate.getUTCDate()) &&
      parsed.months.has(candidate.getUTCMonth() + 1) &&
      parsed.daysOfWeek.has(candidate.getUTCDay())
    ) {
      return candidate;
    }
    candidate.setUTCMinutes(candidate.getUTCMinutes() + 1);
  }

  // Fallback next hour if extreme date edge
  return new Date(fromDate.getTime() + 3600_000);
}

export interface HostCronEntry {
  id: string;
  name: string;
  schedule: string;
  command: string;
  enabled: boolean;
  managed: boolean;
  rawLine: string;
}

const MANAGED_HEADER_RE = /^#\s*serverhub-cron:([a-zA-Z0-9_-]+):(.*)$/;

export function parseCrontabOutput(stdout: string): {
  entries: HostCronEntry[];
  preservedHeaderLines: string[];
} {
  const lines = stdout.split(/\r?\n/);
  const entries: HostCronEntry[] = [];
  const preservedHeaderLines: string[] = [];

  for (let i = 0; i < lines.length; i += 1) {
    const line = (lines[i] ?? '').trimEnd();
    if (!line.trim()) continue;

    const headerMatch = MANAGED_HEADER_RE.exec(line.trim());
    if (headerMatch && i + 1 < lines.length) {
      const nextLine = (lines[i + 1] ?? '').trim();
      const disabled = nextLine.startsWith('#');
      const uncommented = disabled ? nextLine.slice(1).trim() : nextLine;
      const specMatch = /^(@\w+|\S+\s+\S+\s+\S+\s+\S+\s+\S+)\s+(.+)$/.exec(uncommented);
      if (specMatch) {
        entries.push({
          id: headerMatch[1]!,
          name: headerMatch[2]!.trim() || headerMatch[1]!,
          schedule: specMatch[1]!,
          command: specMatch[2]!,
          enabled: !disabled,
          managed: true,
          rawLine: nextLine,
        });
        i += 1;
        continue;
      }
    }

    if (line.trim().startsWith('#')) {
      preservedHeaderLines.push(line);
      continue;
    }

    const specMatch = /^(@\w+|\S+\s+\S+\s+\S+\s+\S+\s+\S+)\s+(.+)$/.exec(line.trim());
    if (specMatch) {
      entries.push({
        id: `unmanaged-${i + 1}`,
        name: `Unmanaged #${entries.length + 1}`,
        schedule: specMatch[1]!,
        command: specMatch[2]!,
        enabled: true,
        managed: false,
        rawLine: line.trim(),
      });
    } else {
      preservedHeaderLines.push(line);
    }
  }

  return { entries, preservedHeaderLines };
}

export function serializeCrontab(entries: HostCronEntry[], preservedHeaderLines: string[]): string {
  const lines: string[] = [...preservedHeaderLines];
  for (const e of entries) {
    if (e.managed) {
      const safeName = e.name.replace(/[\r\n]/g, ' ');
      lines.push(`# serverhub-cron:${e.id}:${safeName}`);
      const cmdLine = `${e.schedule} ${e.command.replace(/[\r\n]/g, ' ')}`;
      lines.push(e.enabled ? cmdLine : `# ${cmdLine}`);
    } else {
      lines.push(e.rawLine);
    }
  }
  const content = lines.join('\n') + (lines.length > 0 ? '\n' : '');
  const b64 = Buffer.from(content, 'utf8').toString('base64');
  return `printf '%s' '${b64}' | base64 -d | crontab -`;
}
