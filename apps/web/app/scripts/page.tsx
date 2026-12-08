'use client';
import { useMutation, useQuery } from '@tanstack/react-query';
import Link from 'next/link';
import { useState } from 'react';
import { apiFetch } from '../../src/api';
import { usePermission } from '../../src/usePermission';

type ScriptInterpreter = 'bash' | 'sh' | 'python3';
type VariableType = 'string' | 'number' | 'identifier' | 'path' | 'boolean' | 'enum';

interface TemplateVariableDef {
  name: string;
  label?: string;
  type: VariableType;
  required?: boolean;
  defaultValue?: string;
  pattern?: string;
  options?: string[];
}

interface VariableDraft {
  name: string;
  label: string;
  type: VariableType;
  required: boolean;
  defaultValue: string;
  pattern: string;
  optionsCsv: string;
}

interface SavedScriptRow {
  id: string;
  name: string;
  description: string | null;
  is_template: boolean;
  interpreter: ScriptInterpreter;
  script_body: string;
  variables: TemplateVariableDef[];
  timeout_seconds: number;
  created_at: string;
  updated_at: string;
}

interface ScheduledCommandRow {
  id: string;
  name: string;
  script_id: string | null;
  script_name: string | null;
  command_body: string | null;
  interpreter: ScriptInterpreter;
  variables: Record<string, string>;
  server_ids: string[];
  cron_expression: string;
  enabled: boolean;
  last_run_at: string | null;
  next_run_at: string | null;
  last_execution_id: string | null;
  created_at: string;
}

interface ExecutionTargetRow {
  id: string;
  execution_id: string;
  server_id: string;
  server_name: string;
  hostname: string;
  status: string;
  exit_code: number | null;
  stdout: string;
  stderr: string;
  error: string | null;
  started_at: string | null;
  finished_at: string | null;
}

interface ExecutionRow {
  id: string;
  script_id: string | null;
  schedule_id: string | null;
  source_type: 'saved_script' | 'template' | 'freeform' | 'scheduled';
  name: string;
  interpreter: ScriptInterpreter;
  rendered_script: string;
  variables: Record<string, string>;
  status: 'pending' | 'running' | 'succeeded' | 'partial_failed' | 'failed';
  created_at?: string;
  started_at: string | null;
  finished_at: string | null;
  target_count?: number;
  succeeded_count?: number;
  failed_count?: number;
}

interface ServerSummary {
  id: string;
  name: string;
  hostname: string;
  status: string;
  environment?: string;
}

type ScriptsTab = 'scripts' | 'freeform' | 'schedules' | 'executions';

function extractPlaceholdersClient(body: string): string[] {
  const seen = new Set<string>();
  const matches = body.matchAll(/\{\{([a-zA-Z0-9_]+)\}\}/g);
  for (const m of matches) {
    if (m[1]) seen.add(m[1]);
  }
  return Array.from(seen);
}

export default function ScriptsPage() {
  const canRead = usePermission()('servers.read');
  const canManage = usePermission()('scripts.manage');
  const canFreeform = usePermission()('scripts.execute_freeform');

  const [tab, setTab] = useState<ScriptsTab>('scripts');
  const [typeFilter, setTypeFilter] = useState<'all' | 'template' | 'script'>('all');
  const [sourceFilter, setSourceFilter] = useState('');
  const [statusFilter, setStatusFilter] = useState('');
  const [notice, setNotice] = useState('');
  const [errorMsg, setErrorMsg] = useState('');

  // Script / template editor state
  const [editorOpen, setEditorOpen] = useState(false);
  const [editingScriptId, setEditingScriptId] = useState<string | null>(null);
  const [scriptName, setScriptName] = useState('');
  const [scriptDesc, setScriptDesc] = useState('');
  const [isTemplate, setIsTemplate] = useState(true);
  const [scriptInterpreter, setScriptInterpreter] = useState<ScriptInterpreter>('bash');
  const [scriptBody, setScriptBody] = useState('systemctl status {{service}}');
  const [timeoutSeconds, setTimeoutSeconds] = useState('60');
  const [variablesDraft, setVariablesDraft] = useState<VariableDraft[]>([
    {
      name: 'service',
      label: 'Service Name',
      type: 'identifier',
      required: true,
      defaultValue: 'ssh',
      pattern: '',
      optionsCsv: '',
    },
  ]);

  // Run script modal/panel state
  const [runTargetScript, setRunTargetScript] = useState<SavedScriptRow | null>(null);
  const [runVariables, setRunVariables] = useState<Record<string, string>>({});
  const [runServerIds, setRunServerIds] = useState<string[]>([]);

  // Free-form state
  const [ffName, setFfName] = useState('Ad-hoc diagnostic');
  const [ffInterpreter, setFfInterpreter] = useState<ScriptInterpreter>('bash');
  const [ffBody, setFfBody] = useState('uname -a && uptime');
  const [ffTimeout, setFfTimeout] = useState('60');
  const [ffServerIds, setFfServerIds] = useState<string[]>([]);

  // Schedule state
  const [schedName, setSchedName] = useState('');
  const [schedMode, setSchedMode] = useState<'script' | 'command'>('script');
  const [schedScriptId, setSchedScriptId] = useState('');
  const [schedVars, setSchedVars] = useState<Record<string, string>>({});
  const [schedCommand, setSchedCommand] = useState('');
  const [schedInterpreter, setSchedInterpreter] = useState<ScriptInterpreter>('bash');
  const [schedCron, setSchedCron] = useState('*/15 * * * *');
  const [schedServerIds, setSchedServerIds] = useState<string[]>([]);

  // Execution detail view
  const [selectedExecutionId, setSelectedExecutionId] = useState<string | null>(null);

  const serversQuery = useQuery({
    queryKey: ['scripts-servers'],
    enabled: canRead,
    queryFn: () => apiFetch<ServerSummary[]>('/servers'),
  });

  const scriptsQuery = useQuery({
    queryKey: ['scripts-list', typeFilter],
    enabled: canRead,
    queryFn: () => apiFetch<SavedScriptRow[]>(`/scripts?type=${typeFilter}`),
  });

  const schedulesQuery = useQuery({
    queryKey: ['script-schedules'],
    enabled: canRead,
    queryFn: () => apiFetch<ScheduledCommandRow[]>('/scripts/schedules'),
  });

  const executionsQuery = useQuery({
    queryKey: ['executions-list', sourceFilter, statusFilter],
    enabled: canRead,
    queryFn: () => {
      const qs = new globalThis.URLSearchParams();
      if (sourceFilter) qs.set('sourceType', sourceFilter);
      if (statusFilter) qs.set('status', statusFilter);
      const q = qs.toString();
      return apiFetch<ExecutionRow[]>(`/executions${q ? `?${q}` : ''}`);
    },
  });

  const executionDetailQuery = useQuery({
    queryKey: ['execution-detail', selectedExecutionId],
    enabled: Boolean(canRead && selectedExecutionId),
    queryFn: () =>
      apiFetch<{ execution: ExecutionRow; targets: ExecutionTargetRow[] }>(
        `/executions/${selectedExecutionId}`,
      ),
  });

  function clearFeedback() {
    setNotice('');
    setErrorMsg('');
  }

  function resetScriptEditor() {
    setEditingScriptId(null);
    setScriptName('');
    setScriptDesc('');
    setIsTemplate(true);
    setScriptInterpreter('bash');
    setScriptBody('systemctl status {{service}}');
    setTimeoutSeconds('60');
    setVariablesDraft([
      {
        name: 'service',
        label: 'Service Name',
        type: 'identifier',
        required: true,
        defaultValue: 'ssh',
        pattern: '',
        optionsCsv: '',
      },
    ]);
  }

  function openEditScript(item: SavedScriptRow) {
    clearFeedback();
    setEditingScriptId(item.id);
    setScriptName(item.name);
    setScriptDesc(item.description ?? '');
    setIsTemplate(item.is_template);
    setScriptInterpreter(item.interpreter);
    setScriptBody(item.script_body);
    setTimeoutSeconds(String(item.timeout_seconds ?? 60));
    setVariablesDraft(
      (item.variables ?? []).map((v) => ({
        name: v.name,
        label: v.label ?? '',
        type: v.type,
        required: v.required !== false,
        defaultValue: v.defaultValue ?? '',
        pattern: v.pattern ?? '',
        optionsCsv: (v.options ?? []).join(', '),
      })),
    );
    setEditorOpen(true);
  }

  function syncPlaceholdersFromBody() {
    const found = extractPlaceholdersClient(scriptBody);
    const byName = new Map(variablesDraft.map((v) => [v.name, v]));
    const next: VariableDraft[] = found.map(
      (name) =>
        byName.get(name) ?? {
          name,
          label: name,
          type: 'string',
          required: true,
          defaultValue: '',
          pattern: '',
          optionsCsv: '',
        },
    );
    setVariablesDraft(next);
  }

  function openRunModal(item: SavedScriptRow) {
    clearFeedback();
    const initialVars: Record<string, string> = {};
    for (const def of item.variables ?? []) {
      initialVars[def.name] = def.defaultValue ?? '';
    }
    setRunVariables(initialVars);
    setRunTargetScript(item);
    if (runServerIds.length === 0 && (serversQuery.data?.length ?? 0) > 0) {
      setRunServerIds([serversQuery.data![0]!.id]);
    }
  }

  const saveScriptMutation = useMutation({
    mutationFn: () => {
      const payload = {
        name: scriptName.trim(),
        description: scriptDesc.trim() || undefined,
        isTemplate,
        interpreter: scriptInterpreter,
        scriptBody,
        timeoutSeconds: Number(timeoutSeconds) || 60,
        variables: isTemplate
          ? variablesDraft.map((v) => ({
              name: v.name.trim(),
              label: v.label.trim() || undefined,
              type: v.type,
              required: v.required,
              defaultValue: v.defaultValue !== '' ? v.defaultValue : undefined,
              pattern: v.pattern.trim() || undefined,
              options:
                v.type === 'enum'
                  ? v.optionsCsv
                      .split(',')
                      .map((o) => o.trim())
                      .filter(Boolean)
                  : undefined,
            }))
          : [],
      };
      if (editingScriptId) {
        return apiFetch<SavedScriptRow>(`/scripts/${editingScriptId}`, {
          method: 'PATCH',
          body: JSON.stringify(payload),
        });
      }
      return apiFetch<SavedScriptRow>('/scripts', {
        method: 'POST',
        body: JSON.stringify(payload),
      });
    },
    onSuccess: (saved) => {
      setErrorMsg('');
      setNotice(`Saved "${saved.name}".`);
      setEditorOpen(false);
      resetScriptEditor();
      void scriptsQuery.refetch();
    },
    onError: (err: Error) => {
      setErrorMsg(err.message);
    },
  });

  const deleteScriptMutation = useMutation({
    mutationFn: (id: string) => apiFetch(`/scripts/${id}`, { method: 'DELETE' }),
    onSuccess: () => {
      setErrorMsg('');
      setNotice('Script deleted.');
      void scriptsQuery.refetch();
    },
    onError: (err: Error) => setErrorMsg(err.message),
  });

  const runScriptMutation = useMutation({
    mutationFn: () => {
      if (!runTargetScript) throw new Error('No script selected.');
      return apiFetch<{ execution: ExecutionRow; targets: ExecutionTargetRow[] }>(
        `/scripts/${runTargetScript.id}/run`,
        {
          method: 'POST',
          body: JSON.stringify({
            serverIds: runServerIds,
            variables: runVariables,
          }),
        },
      );
    },
    onSuccess: (data) => {
      setErrorMsg('');
      setNotice(
        `Execution "${data.execution.name}" finished with status "${data.execution.status}".`,
      );
      setRunTargetScript(null);
      setSelectedExecutionId(data.execution.id);
      setTab('executions');
      void executionsQuery.refetch();
    },
    onError: (err: Error) => setErrorMsg(err.message),
  });

  const runFreeformMutation = useMutation({
    mutationFn: () =>
      apiFetch<{ execution: ExecutionRow; targets: ExecutionTargetRow[] }>(
        '/scripts/execute-freeform',
        {
          method: 'POST',
          body: JSON.stringify({
            name: ffName.trim() || 'Free-form command',
            interpreter: ffInterpreter,
            scriptBody: ffBody,
            timeoutSeconds: Number(ffTimeout) || 60,
            serverIds: ffServerIds,
          }),
        },
      ),
    onSuccess: (data) => {
      setErrorMsg('');
      setNotice(`Free-form execution finished with status "${data.execution.status}".`);
      setSelectedExecutionId(data.execution.id);
      setTab('executions');
      void executionsQuery.refetch();
    },
    onError: (err: Error) => setErrorMsg(err.message),
  });

  const createScheduleMutation = useMutation({
    mutationFn: () =>
      apiFetch<ScheduledCommandRow>('/scripts/schedules', {
        method: 'POST',
        body: JSON.stringify({
          name: schedName.trim(),
          scriptId: schedMode === 'script' ? schedScriptId : undefined,
          variables: schedMode === 'script' ? schedVars : {},
          commandBody: schedMode === 'command' ? schedCommand : undefined,
          interpreter: schedInterpreter,
          serverIds: schedServerIds,
          cronExpression: schedCron.trim(),
          enabled: true,
        }),
      }),
    onSuccess: (created) => {
      setErrorMsg('');
      setNotice(`Scheduled "${created.name}" (${created.cron_expression}).`);
      setSchedName('');
      setSchedCommand('');
      void schedulesQuery.refetch();
    },
    onError: (err: Error) => setErrorMsg(err.message),
  });

  const toggleScheduleMutation = useMutation({
    mutationFn: ({ id, enabled }: { id: string; enabled: boolean }) =>
      apiFetch(`/scripts/schedules/${id}`, {
        method: 'PATCH',
        body: JSON.stringify({ enabled }),
      }),
    onSuccess: () => {
      void schedulesQuery.refetch();
    },
    onError: (err: Error) => setErrorMsg(err.message),
  });

  const deleteScheduleMutation = useMutation({
    mutationFn: (id: string) => apiFetch(`/scripts/schedules/${id}`, { method: 'DELETE' }),
    onSuccess: () => {
      setNotice('Scheduled command removed.');
      void schedulesQuery.refetch();
    },
    onError: (err: Error) => setErrorMsg(err.message),
  });

  const runDueMutation = useMutation({
    mutationFn: () =>
      apiFetch<{ executedCount: number }>('/scripts/schedules/run-due', { method: 'POST' }),
    onSuccess: (res) => {
      setErrorMsg('');
      setNotice(`Executed ${res.executedCount} due schedule(s).`);
      void schedulesQuery.refetch();
      void executionsQuery.refetch();
    },
    onError: (err: Error) => setErrorMsg(err.message),
  });

  if (!canRead) {
    return (
      <section>
        <h1>Scripts, Templates & Scheduled Commands</h1>
        <div className="error-state">
          You lack the <code>servers.read</code> permission required to view scripts.
        </div>
      </section>
    );
  }

  const servers = serversQuery.data ?? [];
  const scripts = scriptsQuery.data ?? [];
  const schedules = schedulesQuery.data ?? [];
  const executions = executionsQuery.data ?? [];
  const selectedSchedScript = scripts.find((s) => s.id === schedScriptId) ?? null;

  function toggleSelection(list: string[], setter: (v: string[]) => void, id: string) {
    setter(list.includes(id) ? list.filter((x) => x !== id) : [...list, id]);
  }

  function renderServerCheckboxes(selected: string[], setter: (v: string[]) => void) {
    return (
      <div style={{ display: 'flex', flexWrap: 'wrap', gap: 8, marginTop: 6 }}>
        {servers.map((srv) => {
          const checked = selected.includes(srv.id);
          return (
            <label
              key={srv.id}
              style={{
                display: 'inline-flex',
                alignItems: 'center',
                gap: 6,
                padding: '0.35rem 0.65rem',
                borderRadius: 6,
                border: '1px solid var(--border)',
                cursor: 'pointer',
                background: checked ? 'var(--bg-subtle)' : 'transparent',
              }}
            >
              <input
                type="checkbox"
                checked={checked}
                onChange={() => toggleSelection(selected, setter, srv.id)}
              />
              <span>{srv.name}</span>
              <span className="muted" style={{ fontSize: 12 }}>
                ({srv.hostname})
              </span>
            </label>
          );
        })}
        {servers.length === 0 && <span className="muted">No servers registered.</span>}
      </div>
    );
  }

  return (
    <section>
      <div className="page-heading" style={{ marginBottom: '0.85rem' }}>
        <div>
          <h1>Scripts, Templates &amp; Scheduled Commands</h1>
          <p>
            Save reusable scripts with input fields, run quick commands, or schedule automatic cron
            runs.
          </p>
        </div>
        <div className="actions">
          {canManage && (
            <button
              className="sub-btn-tint"
              onClick={() => {
                clearFeedback();
                resetScriptEditor();
                setTab('scripts');
                setEditorOpen(true);
              }}
            >
              + New Script / Template
            </button>
          )}
        </div>
      </div>

      <div className="sub-guide-strip">
        <div className="sub-guide-step">
          <span className="sub-guide-num">1</span>
          <div>
            <strong>Create or Pick Script</strong>
            <span>Store reusable Bash/Python scripts with optional variables.</span>
          </div>
        </div>
        <div className="sub-guide-step">
          <span className="sub-guide-num">2</span>
          <div>
            <strong>Choose Servers</strong>
            <span>Select one or multiple Linux hosts to target.</span>
          </div>
        </div>
        <div className="sub-guide-step">
          <span className="sub-guide-num">3</span>
          <div>
            <strong>Run Now or Schedule</strong>
            <span>Execute immediately or automate on a cron schedule.</span>
          </div>
        </div>
      </div>

      {notice && <div className="success-state">{notice}</div>}
      {errorMsg && <div className="error-state">{errorMsg}</div>}

      <div className="tabs" role="tablist" style={{ marginBottom: 16 }}>
        <button
          role="tab"
          aria-selected={tab === 'scripts'}
          className={`tab-button ${tab === 'scripts' ? 'active' : ''}`}
          onClick={() => setTab('scripts')}
        >
          Saved Scripts & Templates ({scripts.length})
        </button>
        <button
          role="tab"
          aria-selected={tab === 'freeform'}
          className={`tab-button ${tab === 'freeform' ? 'active' : ''}`}
          onClick={() => setTab('freeform')}
        >
          Free-form Execution
        </button>
        <button
          role="tab"
          aria-selected={tab === 'schedules'}
          className={`tab-button ${tab === 'schedules' ? 'active' : ''}`}
          onClick={() => setTab('schedules')}
        >
          Scheduled Commands ({schedules.length})
        </button>
        <button
          role="tab"
          aria-selected={tab === 'executions'}
          className={`tab-button ${tab === 'executions' ? 'active' : ''}`}
          onClick={() => setTab('executions')}
        >
          Run History ({executions.length})
        </button>
      </div>

      {tab === 'scripts' && (
        <>
          {editorOpen && canManage && (
            <div className="panel" style={{ marginBottom: 18 }}>
              <div className="page-heading" style={{ marginBottom: 10 }}>
                <h2 style={{ margin: 0 }}>
                  {editingScriptId ? 'Edit Script / Template' : 'Create Script / Template'}
                </h2>
                <button className="secondary" onClick={() => setEditorOpen(false)}>
                  Close
                </button>
              </div>
              <div className="grid-2" style={{ gap: 12 }}>
                <div>
                  <label>Name</label>
                  <input
                    value={scriptName}
                    onChange={(e) => setScriptName(e.target.value)}
                    placeholder="e.g. Check Service Status"
                  />
                </div>
                <div>
                  <label>Kind & Interpreter</label>
                  <div style={{ display: 'flex', gap: 8 }}>
                    <select
                      value={isTemplate ? 'template' : 'script'}
                      onChange={(e) => setIsTemplate(e.target.value === 'template')}
                    >
                      <option value="template">Variable Template</option>
                      <option value="script">Saved Script</option>
                    </select>
                    <select
                      value={scriptInterpreter}
                      onChange={(e) => setScriptInterpreter(e.target.value as ScriptInterpreter)}
                    >
                      <option value="bash">bash</option>
                      <option value="sh">sh</option>
                      <option value="python3">python3</option>
                    </select>
                    <input
                      type="number"
                      min={5}
                      max={3600}
                      value={timeoutSeconds}
                      onChange={(e) => setTimeoutSeconds(e.target.value)}
                      style={{ width: 95 }}
                      title="Timeout in seconds"
                    />
                  </div>
                </div>
              </div>

              <div style={{ marginTop: 10 }}>
                <label>Description</label>
                <input
                  value={scriptDesc}
                  onChange={(e) => setScriptDesc(e.target.value)}
                  placeholder="What this script does"
                />
              </div>

              <div style={{ marginTop: 10 }}>
                <div
                  style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}
                >
                  <label>
                    Script Body{' '}
                    {isTemplate && (
                      <span className="muted">(use {`{{variable}}`} placeholders)</span>
                    )}
                  </label>
                  {isTemplate && (
                    <button type="button" className="secondary" onClick={syncPlaceholdersFromBody}>
                      Sync Placeholders
                    </button>
                  )}
                </div>
                <textarea
                  rows={6}
                  value={scriptBody}
                  onChange={(e) => setScriptBody(e.target.value)}
                  style={{ fontFamily: 'monospace', width: '100%' }}
                />
              </div>

              {isTemplate && (
                <div style={{ marginTop: 14 }}>
                  <div
                    style={{
                      display: 'flex',
                      justifyContent: 'space-between',
                      alignItems: 'center',
                      marginBottom: 8,
                    }}
                  >
                    <strong>Template Variables ({variablesDraft.length})</strong>
                    <button
                      type="button"
                      className="secondary"
                      onClick={() =>
                        setVariablesDraft([
                          ...variablesDraft,
                          {
                            name: `var_${variablesDraft.length + 1}`,
                            label: '',
                            type: 'string',
                            required: true,
                            defaultValue: '',
                            pattern: '',
                            optionsCsv: '',
                          },
                        ])
                      }
                    >
                      + Add Variable
                    </button>
                  </div>

                  {variablesDraft.map((v, idx) => (
                    <div
                      key={idx}
                      style={{
                        display: 'grid',
                        gridTemplateColumns: '1.1fr 1.1fr 1fr 1fr 1.2fr auto auto',
                        gap: 8,
                        alignItems: 'center',
                        marginBottom: 8,
                      }}
                    >
                      <input
                        value={v.name}
                        onChange={(e) => {
                          const copy = [...variablesDraft];
                          copy[idx] = { ...v, name: e.target.value };
                          setVariablesDraft(copy);
                        }}
                        placeholder="name"
                      />
                      <input
                        value={v.label}
                        onChange={(e) => {
                          const copy = [...variablesDraft];
                          copy[idx] = { ...v, label: e.target.value };
                          setVariablesDraft(copy);
                        }}
                        placeholder="Display label"
                      />
                      <select
                        value={v.type}
                        onChange={(e) => {
                          const copy = [...variablesDraft];
                          copy[idx] = { ...v, type: e.target.value as VariableType };
                          setVariablesDraft(copy);
                        }}
                      >
                        <option value="identifier">identifier</option>
                        <option value="path">path</option>
                        <option value="number">number</option>
                        <option value="boolean">boolean</option>
                        <option value="enum">enum</option>
                        <option value="string">string</option>
                      </select>
                      <input
                        value={v.defaultValue}
                        onChange={(e) => {
                          const copy = [...variablesDraft];
                          copy[idx] = { ...v, defaultValue: e.target.value };
                          setVariablesDraft(copy);
                        }}
                        placeholder="Default value"
                      />
                      <input
                        value={v.type === 'enum' ? v.optionsCsv : v.pattern}
                        onChange={(e) => {
                          const copy = [...variablesDraft];
                          copy[idx] =
                            v.type === 'enum'
                              ? { ...v, optionsCsv: e.target.value }
                              : { ...v, pattern: e.target.value };
                          setVariablesDraft(copy);
                        }}
                        placeholder={
                          v.type === 'enum' ? 'opt1, opt2, opt3' : 'Optional regex pattern'
                        }
                      />
                      <label style={{ display: 'inline-flex', alignItems: 'center', gap: 4 }}>
                        <input
                          type="checkbox"
                          checked={v.required}
                          onChange={(e) => {
                            const copy = [...variablesDraft];
                            copy[idx] = { ...v, required: e.target.checked };
                            setVariablesDraft(copy);
                          }}
                        />
                        Req
                      </label>
                      <button
                        type="button"
                        className="secondary"
                        onClick={() =>
                          setVariablesDraft(variablesDraft.filter((_, i) => i !== idx))
                        }
                      >
                        Remove
                      </button>
                    </div>
                  ))}
                </div>
              )}

              <div style={{ marginTop: 14, display: 'flex', gap: 8 }}>
                <button
                  disabled={saveScriptMutation.isPending}
                  onClick={() => saveScriptMutation.mutate()}
                >
                  {saveScriptMutation.isPending ? 'Saving...' : 'Save'}
                </button>
                <button
                  type="button"
                  className="secondary"
                  onClick={() => {
                    setEditorOpen(false);
                    resetScriptEditor();
                  }}
                >
                  Cancel
                </button>
              </div>
            </div>
          )}

          {runTargetScript && (
            <div className="panel" style={{ marginBottom: 18, borderColor: 'var(--accent)' }}>
              <div className="page-heading" style={{ marginBottom: 10 }}>
                <div>
                  <h2 style={{ margin: 0 }}>Run: {runTargetScript.name}</h2>
                  <p className="muted" style={{ margin: '4px 0 0' }}>
                    Interpreter: <code>{runTargetScript.interpreter}</code> | Timeout:{' '}
                    {runTargetScript.timeout_seconds}s
                  </p>
                </div>
                <button className="secondary" onClick={() => setRunTargetScript(null)}>
                  Cancel
                </button>
              </div>

              {(runTargetScript.variables ?? []).length > 0 && (
                <div style={{ marginBottom: 12 }}>
                  <strong>Template Variables</strong>
                  <div className="grid-2" style={{ gap: 10, marginTop: 8 }}>
                    {(runTargetScript.variables ?? []).map((def) => (
                      <div key={def.name}>
                        <label>
                          {def.label ?? def.name} <code>({def.type})</code>
                          {def.required !== false ? ' *' : ''}
                        </label>
                        {def.type === 'enum' && (def.options ?? []).length > 0 ? (
                          <select
                            value={runVariables[def.name] ?? ''}
                            onChange={(e) =>
                              setRunVariables({ ...runVariables, [def.name]: e.target.value })
                            }
                          >
                            <option value="">Select value...</option>
                            {(def.options ?? []).map((opt) => (
                              <option key={opt} value={opt}>
                                {opt}
                              </option>
                            ))}
                          </select>
                        ) : def.type === 'boolean' ? (
                          <select
                            value={runVariables[def.name] ?? ''}
                            onChange={(e) =>
                              setRunVariables({ ...runVariables, [def.name]: e.target.value })
                            }
                          >
                            <option value="">Select boolean...</option>
                            <option value="true">true</option>
                            <option value="false">false</option>
                          </select>
                        ) : (
                          <input
                            value={runVariables[def.name] ?? ''}
                            onChange={(e) =>
                              setRunVariables({ ...runVariables, [def.name]: e.target.value })
                            }
                            placeholder={def.defaultValue ?? `Enter ${def.type}`}
                          />
                        )}
                      </div>
                    ))}
                  </div>
                </div>
              )}

              <div>
                <strong>Target Servers ({runServerIds.length} selected)</strong>
                {renderServerCheckboxes(runServerIds, setRunServerIds)}
              </div>

              <div style={{ marginTop: 14, display: 'flex', gap: 8 }}>
                <button
                  disabled={runScriptMutation.isPending || runServerIds.length === 0}
                  onClick={() => runScriptMutation.mutate()}
                >
                  {runScriptMutation.isPending ? 'Running...' : 'Execute on Selected Servers'}
                </button>
                <button className="secondary" onClick={() => setRunTargetScript(null)}>
                  Close
                </button>
              </div>
            </div>
          )}

          <div className="panel">
            <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: 12 }}>
              <div style={{ display: 'flex', gap: 8 }}>
                {(['all', 'template', 'script'] as const).map((f) => (
                  <button
                    key={f}
                    className={typeFilter === f ? '' : 'secondary'}
                    onClick={() => setTypeFilter(f)}
                  >
                    {f === 'all' ? 'All' : f === 'template' ? 'Templates' : 'Saved Scripts'}
                  </button>
                ))}
              </div>
            </div>

            <table>
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Kind</th>
                  <th>Interpreter</th>
                  <th>Variables</th>
                  <th>Timeout</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {scripts.map((item) => (
                  <tr key={item.id}>
                    <td>
                      <strong>{item.name}</strong>
                      {item.description && (
                        <div className="muted" style={{ fontSize: 12 }}>
                          {item.description}
                        </div>
                      )}
                    </td>
                    <td>{item.is_template ? 'Template' : 'Saved Script'}</td>
                    <td>
                      <code>{item.interpreter}</code>
                    </td>
                    <td>
                      {(item.variables ?? []).length > 0 ? (
                        <code>{(item.variables ?? []).map((v) => v.name).join(', ')}</code>
                      ) : (
                        <span className="muted">None</span>
                      )}
                    </td>
                    <td>{item.timeout_seconds}s</td>
                    <td>
                      <div className="actions">
                        {canManage && (
                          <>
                            <button onClick={() => openRunModal(item)}>Run</button>
                            <button className="secondary" onClick={() => openEditScript(item)}>
                              Edit
                            </button>
                            <button
                              className="secondary"
                              onClick={() => deleteScriptMutation.mutate(item.id)}
                            >
                              Delete
                            </button>
                          </>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
                {scripts.length === 0 && (
                  <tr>
                    <td colSpan={6} className="muted">
                      No saved scripts or templates yet.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </>
      )}

      {tab === 'freeform' && (
        <div className="panel">
          <h2>Free-form Script Execution</h2>
          {!canFreeform ? (
            <div className="error-state">
              Restricted: your role does not hold <code>scripts.execute_freeform</code>. Use a
              pre-approved Saved Script or Template instead.
            </div>
          ) : (
            <>
              <div className="grid-2" style={{ gap: 12 }}>
                <div>
                  <label>Execution Name</label>
                  <input value={ffName} onChange={(e) => setFfName(e.target.value)} />
                </div>
                <div style={{ display: 'flex', gap: 8 }}>
                  <div style={{ flex: 1 }}>
                    <label>Interpreter</label>
                    <select
                      value={ffInterpreter}
                      onChange={(e) => setFfInterpreter(e.target.value as ScriptInterpreter)}
                    >
                      <option value="bash">bash</option>
                      <option value="sh">sh</option>
                      <option value="python3">python3</option>
                    </select>
                  </div>
                  <div style={{ width: 120 }}>
                    <label>Timeout (s)</label>
                    <input
                      type="number"
                      min={5}
                      max={3600}
                      value={ffTimeout}
                      onChange={(e) => setFfTimeout(e.target.value)}
                    />
                  </div>
                </div>
              </div>

              <div style={{ marginTop: 10 }}>
                <label>Script / Command Body</label>
                <textarea
                  rows={6}
                  value={ffBody}
                  onChange={(e) => setFfBody(e.target.value)}
                  style={{ fontFamily: 'monospace', width: '100%' }}
                />
              </div>

              <div style={{ marginTop: 12 }}>
                <strong>Target Servers ({ffServerIds.length} selected)</strong>
                {renderServerCheckboxes(ffServerIds, setFfServerIds)}
              </div>

              <div style={{ marginTop: 14 }}>
                <button
                  disabled={runFreeformMutation.isPending || ffServerIds.length === 0}
                  onClick={() => runFreeformMutation.mutate()}
                >
                  {runFreeformMutation.isPending ? 'Executing...' : 'Run Free-form Command'}
                </button>
              </div>
            </>
          )}
        </div>
      )}

      {tab === 'schedules' && (
        <>
          {canManage && (
            <div className="panel" style={{ marginBottom: 18 }}>
              <div className="page-heading" style={{ marginBottom: 10 }}>
                <h2 style={{ margin: 0 }}>Create Scheduled Command</h2>
                <button
                  className="secondary"
                  disabled={runDueMutation.isPending}
                  onClick={() => runDueMutation.mutate()}
                >
                  {runDueMutation.isPending ? 'Running Due...' : 'Run Due Schedules Now'}
                </button>
              </div>

              <div className="grid-2" style={{ gap: 12 }}>
                <div>
                  <label>Schedule Name</label>
                  <input
                    value={schedName}
                    onChange={(e) => setSchedName(e.target.value)}
                    placeholder="e.g. Hourly Disk Usage Report"
                  />
                </div>
                <div>
                  <label>Cron Expression (5 fields: min hour dom mon dow)</label>
                  <div style={{ display: 'flex', gap: 8 }}>
                    <input
                      value={schedCron}
                      onChange={(e) => setSchedCron(e.target.value)}
                      placeholder="*/15 * * * *"
                    />
                    <button
                      type="button"
                      className="secondary"
                      onClick={() => setSchedCron('* * * * *')}
                    >
                      Every min
                    </button>
                    <button
                      type="button"
                      className="secondary"
                      onClick={() => setSchedCron('0 * * * *')}
                    >
                      Hourly
                    </button>
                  </div>
                </div>
              </div>

              <div style={{ marginTop: 10, display: 'flex', gap: 12 }}>
                <label style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                  <input
                    type="radio"
                    checked={schedMode === 'script'}
                    onChange={() => setSchedMode('script')}
                  />
                  Saved Script / Template
                </label>
                {canFreeform && (
                  <label style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
                    <input
                      type="radio"
                      checked={schedMode === 'command'}
                      onChange={() => setSchedMode('command')}
                    />
                    Ad-hoc Command
                  </label>
                )}
              </div>

              {schedMode === 'script' ? (
                <div style={{ marginTop: 10 }}>
                  <label>Select Script or Template</label>
                  <select
                    value={schedScriptId}
                    onChange={(e) => {
                      const id = e.target.value;
                      setSchedScriptId(id);
                      const found = scripts.find((s) => s.id === id);
                      const defaults: Record<string, string> = {};
                      for (const v of found?.variables ?? []) {
                        defaults[v.name] = v.defaultValue ?? '';
                      }
                      setSchedVars(defaults);
                    }}
                  >
                    <option value="">Choose a script/template...</option>
                    {scripts.map((s) => (
                      <option key={s.id} value={s.id}>
                        {s.name} ({s.is_template ? 'Template' : 'Script'})
                      </option>
                    ))}
                  </select>

                  {selectedSchedScript && (selectedSchedScript.variables ?? []).length > 0 && (
                    <div className="grid-2" style={{ gap: 10, marginTop: 10 }}>
                      {(selectedSchedScript.variables ?? []).map((v) => (
                        <div key={v.name}>
                          <label>
                            {v.label ?? v.name} <code>({v.type})</code>
                          </label>
                          <input
                            value={schedVars[v.name] ?? ''}
                            onChange={(e) =>
                              setSchedVars({ ...schedVars, [v.name]: e.target.value })
                            }
                            placeholder={v.defaultValue ?? `Enter ${v.type}`}
                          />
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              ) : (
                <div style={{ marginTop: 10 }}>
                  <div style={{ display: 'flex', gap: 8, marginBottom: 8 }}>
                    <select
                      value={schedInterpreter}
                      onChange={(e) => setSchedInterpreter(e.target.value as ScriptInterpreter)}
                      style={{ width: 140 }}
                    >
                      <option value="bash">bash</option>
                      <option value="sh">sh</option>
                      <option value="python3">python3</option>
                    </select>
                  </div>
                  <textarea
                    rows={4}
                    value={schedCommand}
                    onChange={(e) => setSchedCommand(e.target.value)}
                    style={{ fontFamily: 'monospace', width: '100%' }}
                    placeholder="df -h"
                  />
                </div>
              )}

              <div style={{ marginTop: 12 }}>
                <strong>Target Servers ({schedServerIds.length} selected)</strong>
                {renderServerCheckboxes(schedServerIds, setSchedServerIds)}
              </div>

              <div style={{ marginTop: 14 }}>
                <button
                  disabled={createScheduleMutation.isPending || schedServerIds.length === 0}
                  onClick={() => createScheduleMutation.mutate()}
                >
                  {createScheduleMutation.isPending ? 'Saving...' : 'Create Schedule'}
                </button>
              </div>
            </div>
          )}

          <div className="panel">
            <table>
              <thead>
                <tr>
                  <th>Name</th>
                  <th>Cron</th>
                  <th>Source</th>
                  <th>Targets</th>
                  <th>Next Run</th>
                  <th>Status</th>
                  <th>Actions</th>
                </tr>
              </thead>
              <tbody>
                {schedules.map((sch) => (
                  <tr key={sch.id}>
                    <td>
                      <strong>{sch.name}</strong>
                    </td>
                    <td>
                      <code>{sch.cron_expression}</code>
                    </td>
                    <td>
                      {sch.script_name ?? <code>{(sch.command_body ?? '').slice(0, 48)}</code>}
                    </td>
                    <td>{sch.server_ids.length} server(s)</td>
                    <td>{sch.next_run_at ? new Date(sch.next_run_at).toLocaleString() : '—'}</td>
                    <td>{sch.enabled ? 'Enabled' : 'Paused'}</td>
                    <td>
                      <div className="actions">
                        {sch.last_execution_id && (
                          <button
                            className="secondary"
                            onClick={() => {
                              setSelectedExecutionId(sch.last_execution_id);
                              setTab('executions');
                            }}
                          >
                            Last Output
                          </button>
                        )}
                        {canManage && (
                          <>
                            <button
                              className="secondary"
                              onClick={() =>
                                toggleScheduleMutation.mutate({
                                  id: sch.id,
                                  enabled: !sch.enabled,
                                })
                              }
                            >
                              {sch.enabled ? 'Pause' : 'Resume'}
                            </button>
                            <button
                              className="secondary"
                              onClick={() => deleteScheduleMutation.mutate(sch.id)}
                            >
                              Delete
                            </button>
                          </>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
                {schedules.length === 0 && (
                  <tr>
                    <td colSpan={7} className="muted">
                      No scheduled commands configured.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </>
      )}

      {tab === 'executions' && (
        <div style={{ display: 'grid', gap: 16 }}>
          <div className="panel">
            <div
              style={{
                display: 'flex',
                justifyContent: 'space-between',
                alignItems: 'center',
                flexWrap: 'wrap',
                gap: 10,
                marginBottom: 12,
              }}
            >
              <div style={{ display: 'flex', gap: 8 }}>
                <select value={sourceFilter} onChange={(e) => setSourceFilter(e.target.value)}>
                  <option value="">All Sources</option>
                  <option value="template">Templates</option>
                  <option value="saved_script">Saved Scripts</option>
                  <option value="scheduled">Scheduled</option>
                  <option value="freeform">Free-form</option>
                </select>
                <select value={statusFilter} onChange={(e) => setStatusFilter(e.target.value)}>
                  <option value="">All Statuses</option>
                  <option value="succeeded">Succeeded</option>
                  <option value="partial_failed">Partial Failed</option>
                  <option value="failed">Failed</option>
                  <option value="running">Running</option>
                </select>
              </div>
              <button className="secondary" onClick={() => void executionsQuery.refetch()}>
                Refresh
              </button>
            </div>

            <table>
              <thead>
                <tr>
                  <th>Execution</th>
                  <th>Source</th>
                  <th>Interpreter</th>
                  <th>Targets</th>
                  <th>Status</th>
                  <th>Started</th>
                  <th>Details</th>
                </tr>
              </thead>
              <tbody>
                {executions.map((ex) => (
                  <tr key={ex.id}>
                    <td>
                      <strong>{ex.name}</strong>
                    </td>
                    <td>{ex.source_type}</td>
                    <td>
                      <code>{ex.interpreter}</code>
                    </td>
                    <td>
                      {ex.succeeded_count ?? 0}/{ex.target_count ?? 0} ok
                      {(ex.failed_count ?? 0) > 0 ? ` (${ex.failed_count} failed)` : ''}
                    </td>
                    <td>
                      <span className="badge" data-status={ex.status}>
                        {ex.status}
                      </span>
                    </td>
                    <td>
                      {ex.started_at || ex.created_at
                        ? new Date((ex.started_at ?? ex.created_at)!).toLocaleString()
                        : '—'}
                    </td>
                    <td>
                      <button className="secondary" onClick={() => setSelectedExecutionId(ex.id)}>
                        View Output
                      </button>
                    </td>
                  </tr>
                ))}
                {executions.length === 0 && (
                  <tr>
                    <td colSpan={7} className="muted">
                      No executions recorded yet.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>

          {selectedExecutionId && executionDetailQuery.data && (
            <div className="panel">
              <div className="page-heading" style={{ marginBottom: 10 }}>
                <div>
                  <h2 style={{ margin: 0 }}>Output: {executionDetailQuery.data.execution.name}</h2>
                  <p className="muted" style={{ margin: '4px 0 0' }}>
                    ID: <code>{executionDetailQuery.data.execution.id}</code> | Source:{' '}
                    {executionDetailQuery.data.execution.source_type} | Status:{' '}
                    <strong>{executionDetailQuery.data.execution.status}</strong>
                  </p>
                </div>
                <button className="secondary" onClick={() => setSelectedExecutionId(null)}>
                  Close Output
                </button>
              </div>

              <div style={{ marginBottom: 14 }}>
                <strong>Rendered Script</strong>
                <pre
                  style={{
                    background: 'var(--bg-subtle)',
                    padding: 10,
                    borderRadius: 6,
                    overflowX: 'auto',
                  }}
                >
                  {executionDetailQuery.data.execution.rendered_script}
                </pre>
              </div>

              <strong>Per-Server Target Results</strong>
              <div style={{ display: 'grid', gap: 12, marginTop: 8 }}>
                {executionDetailQuery.data.targets.map((t) => (
                  <div
                    key={t.id}
                    style={{
                      border: '1px solid var(--border)',
                      borderRadius: 10,
                      padding: 12,
                    }}
                  >
                    <div
                      style={{
                        display: 'flex',
                        justifyContent: 'space-between',
                        alignItems: 'center',
                        marginBottom: 8,
                      }}
                    >
                      <div>
                        <Link href={`/servers/${t.server_id}/overview`}>
                          <strong>{t.server_name}</strong>
                        </Link>{' '}
                        <span className="muted">({t.hostname})</span>
                      </div>
                      <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
                        <span className="muted">
                          Exit: <code>{t.exit_code ?? '—'}</code>
                        </span>
                        <span className="badge" data-status={t.status}>
                          {t.status}
                        </span>
                      </div>
                    </div>
                    {t.error && (
                      <div className="error-state" style={{ marginBottom: 8 }}>
                        {t.error}
                      </div>
                    )}
                    {t.stdout && (
                      <>
                        <div className="muted" style={{ fontSize: 12 }}>
                          STDOUT
                        </div>
                        <pre
                          style={{
                            background: 'var(--bg-subtle)',
                            padding: 8,
                            borderRadius: 6,
                            overflowX: 'auto',
                            margin: '4px 0',
                          }}
                        >
                          {t.stdout}
                        </pre>
                      </>
                    )}
                    {t.stderr && (
                      <>
                        <div className="muted" style={{ fontSize: 12 }}>
                          STDERR
                        </div>
                        <pre className="error-state" style={{ overflowX: 'auto', margin: '4px 0' }}>
                          {t.stderr}
                        </pre>
                      </>
                    )}
                    {!t.stdout && !t.stderr && !t.error && <div className="muted">(no output)</div>}
                  </div>
                ))}
              </div>
            </div>
          )}
        </div>
      )}
    </section>
  );
}
