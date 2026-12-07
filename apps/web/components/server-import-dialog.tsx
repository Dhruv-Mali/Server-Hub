'use client';
import { useMutation } from '@tanstack/react-query';
import { useState, type ChangeEvent } from 'react';
import { API_BASE_URL, apiFetch } from '../src/api';

type ImportRowData = {
  name: string;
  hostname: string;
  port: number;
  username: string;
  authType: 'password' | 'private_key';
  password: string;
  privateKey: string;
  passphrase: string;
  environment: string;
  project: string;
  category: string;
  os: string;
  groups: string[];
  tags: string[];
};

type ValidatedImportRow = {
  rowNumber: number;
  data: ImportRowData;
  errors: Array<{ field: string; message: string }>;
  duplicate: { reason: string; message: string } | null;
  valid: boolean;
};

type ValidationReport = {
  rows: ValidatedImportRow[];
  summary: {
    total: number;
    validCount: number;
    errorCount: number;
    duplicateCount: number;
  };
};

function fileToBase64(file: globalThis.File): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new globalThis.FileReader();
    reader.onload = () => {
      const result = String(reader.result ?? '');
      const comma = result.indexOf(',');
      resolve(comma >= 0 ? result.slice(comma + 1) : result);
    };
    reader.onerror = () => reject(new Error('Failed to read file'));
    reader.readAsDataURL(file);
  });
}

export function ServerImportDialog({
  onClose,
  onImported,
}: {
  onClose: () => void;
  onImported: (result: { importedCount: number; skippedCount: number }) => void;
}) {
  const [filename, setFilename] = useState('');
  const [rows, setRows] = useState<ValidatedImportRow[]>([]);
  const [summary, setSummary] = useState<ValidationReport['summary'] | null>(null);
  const [duplicateStrategy, setDuplicateStrategy] = useState<'skip' | 'error'>('skip');
  const [parseError, setParseError] = useState('');

  const previewMutation = useMutation({
    mutationFn: async (file: globalThis.File) => {
      const contentBase64 = await fileToBase64(file);
      return apiFetch<ValidationReport>('/servers/import/preview', {
        method: 'POST',
        body: JSON.stringify({ filename: file.name, contentBase64 }),
      });
    },
    onSuccess: (report) => {
      setParseError('');
      setRows(report.rows);
      setSummary(report.summary);
    },
    onError: (err) => {
      setParseError(err instanceof Error ? err.message : 'Unable to parse import file');
    },
  });

  const validateMutation = useMutation({
    mutationFn: (currentRows: ValidatedImportRow[]) =>
      apiFetch<ValidationReport>('/servers/import/validate', {
        method: 'POST',
        body: JSON.stringify({
          rows: currentRows.map((r) => ({ rowNumber: r.rowNumber, ...r.data })),
        }),
      }),
    onSuccess: (report) => {
      setRows(report.rows);
      setSummary(report.summary);
    },
  });

  const commitMutation = useMutation({
    mutationFn: () =>
      apiFetch<{ importedCount: number; skippedCount: number }>('/servers/import/commit', {
        method: 'POST',
        body: JSON.stringify({
          rows: rows.map((r) => ({ rowNumber: r.rowNumber, ...r.data })),
          duplicateStrategy,
        }),
      }),
    onSuccess: (res) => {
      onImported(res);
    },
  });

  const handleFileChange = (event: ChangeEvent<globalThis.HTMLInputElement>) => {
    const file = event.target.files?.[0];
    if (!file) return;
    setFilename(file.name);
    previewMutation.mutate(file);
  };

  const updateRowField = (idx: number, patch: Partial<ImportRowData>) => {
    setRows((prev) =>
      prev.map((row, i) => (i === idx ? { ...row, data: { ...row.data, ...patch } } : row)),
    );
  };

  const removeRow = (idx: number) => {
    setRows((prev) => prev.filter((_, i) => i !== idx));
  };

  const downloadTemplate = async (format: 'csv' | 'xlsx') => {
    const response = await fetch(`${API_BASE_URL}/servers/import/template?format=${format}`, {
      credentials: 'include',
    });
    if (!response.ok) return;
    const blob = await response.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `servers-import-template.${format}`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const hasFieldErrors = rows.some((r) => r.errors.length > 0);
  const hasBlockingDuplicates =
    duplicateStrategy === 'error' && rows.some((r) => r.duplicate !== null);

  return (
    <div className="dialog-backdrop" role="dialog" aria-modal="true">
      <div className="dialog import-dialog">
        <div className="dialog-heading">
          <div>
            <small>Bulk Server Import</small>
            <h2>Import CSV or Excel (.xlsx)</h2>
          </div>
          <button className="icon-button" onClick={onClose} aria-label="Close">
            ×
          </button>
        </div>

        <div className="import-toolbar">
          <label style={{ flex: 1 }}>
            Upload CSV or Excel file
            <input
              aria-label="Import file"
              type="file"
              accept=".csv,.xlsx,.xls"
              onChange={handleFileChange}
            />
          </label>
          <div className="actions">
            <button
              type="button"
              className="secondary"
              onClick={() => void downloadTemplate('csv')}
            >
              CSV template
            </button>
            <button
              type="button"
              className="secondary"
              onClick={() => void downloadTemplate('xlsx')}
            >
              Excel template
            </button>
          </div>
        </div>

        {parseError && <div className="error-state">{parseError}</div>}
        {previewMutation.isPending && <div className="loading-state">Parsing {filename}…</div>}

        {rows.length > 0 && (
          <>
            <div className="import-summary">
              <span>
                File: <strong>{filename || 'edited rows'}</strong> · Total: {rows.length}
              </span>
              {summary && (
                <span>
                  Valid: <strong>{summary.validCount}</strong> · Errors:{' '}
                  <strong style={{ color: summary.errorCount > 0 ? 'var(--danger)' : undefined }}>
                    {summary.errorCount}
                  </strong>{' '}
                  · Duplicates: <strong>{summary.duplicateCount}</strong>
                </span>
              )}
              <div className="actions">
                <select
                  aria-label="Duplicate handling"
                  value={duplicateStrategy}
                  onChange={(e) => setDuplicateStrategy(e.target.value as 'skip' | 'error')}
                  style={{ width: 'auto' }}
                >
                  <option value="skip">Skip duplicate rows</option>
                  <option value="error">Block on duplicates</option>
                </select>
                <button
                  type="button"
                  className="secondary"
                  disabled={validateMutation.isPending}
                  onClick={() => validateMutation.mutate(rows)}
                >
                  {validateMutation.isPending ? 'Validating…' : 'Re-validate'}
                </button>
              </div>
            </div>

            <div className="table-wrap" style={{ maxHeight: '48vh', overflowY: 'auto' }}>
              <table className="import-table">
                <thead>
                  <tr>
                    <th>Row</th>
                    <th>Name</th>
                    <th>Hostname</th>
                    <th>Port</th>
                    <th>Username</th>
                    <th>Auth</th>
                    <th>Secret</th>
                    <th>Environment</th>
                    <th>Project</th>
                    <th>Groups</th>
                    <th>Tags</th>
                    <th>Validation</th>
                    <th></th>
                  </tr>
                </thead>
                <tbody>
                  {rows.map((row, idx) => (
                    <tr
                      key={`${row.rowNumber}-${idx}`}
                      className={
                        row.errors.length > 0
                          ? 'row-error'
                          : row.duplicate
                            ? 'row-duplicate'
                            : undefined
                      }
                    >
                      <td>{row.rowNumber}</td>
                      <td>
                        <input
                          aria-label={`Row ${row.rowNumber} name`}
                          value={row.data.name}
                          onChange={(e) => updateRowField(idx, { name: e.target.value })}
                        />
                      </td>
                      <td>
                        <input
                          aria-label={`Row ${row.rowNumber} hostname`}
                          value={row.data.hostname}
                          onChange={(e) => updateRowField(idx, { hostname: e.target.value })}
                        />
                      </td>
                      <td>
                        <input
                          aria-label={`Row ${row.rowNumber} port`}
                          type="number"
                          style={{ width: 76 }}
                          value={row.data.port}
                          onChange={(e) => updateRowField(idx, { port: Number(e.target.value) })}
                        />
                      </td>
                      <td>
                        <input
                          aria-label={`Row ${row.rowNumber} username`}
                          value={row.data.username}
                          onChange={(e) => updateRowField(idx, { username: e.target.value })}
                        />
                      </td>
                      <td>
                        <select
                          aria-label={`Row ${row.rowNumber} authType`}
                          value={row.data.authType}
                          onChange={(e) =>
                            updateRowField(idx, {
                              authType: e.target.value as 'password' | 'private_key',
                            })
                          }
                        >
                          <option value="password">Password</option>
                          <option value="private_key">Private key</option>
                        </select>
                      </td>
                      <td>
                        {row.data.authType === 'password' ? (
                          <input
                            aria-label={`Row ${row.rowNumber} password`}
                            type="password"
                            placeholder="Password"
                            value={row.data.password}
                            onChange={(e) => updateRowField(idx, { password: e.target.value })}
                          />
                        ) : (
                          <input
                            aria-label={`Row ${row.rowNumber} privateKey`}
                            placeholder="PEM private key"
                            value={row.data.privateKey}
                            onChange={(e) => updateRowField(idx, { privateKey: e.target.value })}
                          />
                        )}
                      </td>
                      <td>
                        <select
                          aria-label={`Row ${row.rowNumber} environment`}
                          value={row.data.environment}
                          onChange={(e) => updateRowField(idx, { environment: e.target.value })}
                        >
                          <option value="">None</option>
                          <option value="Production">Production</option>
                          <option value="Development">Development</option>
                          <option value="Testing">Testing</option>
                          <option value="Backup">Backup</option>
                        </select>
                      </td>
                      <td>
                        <input
                          aria-label={`Row ${row.rowNumber} project`}
                          value={row.data.project}
                          onChange={(e) => updateRowField(idx, { project: e.target.value })}
                        />
                      </td>
                      <td>
                        <input
                          aria-label={`Row ${row.rowNumber} groups`}
                          placeholder="g1, g2"
                          value={row.data.groups.join(', ')}
                          onChange={(e) =>
                            updateRowField(idx, {
                              groups: e.target.value
                                .split(',')
                                .map((s) => s.trim())
                                .filter(Boolean),
                            })
                          }
                        />
                      </td>
                      <td>
                        <input
                          aria-label={`Row ${row.rowNumber} tags`}
                          placeholder="Production"
                          value={row.data.tags.join(', ')}
                          onChange={(e) =>
                            updateRowField(idx, {
                              tags: e.target.value
                                .split(',')
                                .map((s) => s.trim())
                                .filter(Boolean),
                            })
                          }
                        />
                      </td>
                      <td style={{ whiteSpace: 'normal', minWidth: 190 }}>
                        {row.errors.length === 0 && !row.duplicate ? (
                          <span style={{ color: 'var(--success)' }}>Valid</span>
                        ) : (
                          <div style={{ display: 'grid', gap: '0.2rem', fontSize: '0.78rem' }}>
                            {row.errors.map((e, eIdx) => (
                              <span key={eIdx} style={{ color: 'var(--danger)' }}>
                                {e.field}: {e.message}
                              </span>
                            ))}
                            {row.duplicate && (
                              <span style={{ color: '#b45309' }}>
                                Duplicate: {row.duplicate.message}
                              </span>
                            )}
                          </div>
                        )}
                      </td>
                      <td>
                        <button
                          type="button"
                          className="icon-button"
                          title="Remove row"
                          onClick={() => removeRow(idx)}
                        >
                          ×
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </>
        )}

        {commitMutation.isError && (
          <div className="error-state">{commitMutation.error.message}</div>
        )}

        <div className="dialog-actions">
          <button type="button" className="secondary" onClick={onClose}>
            Cancel
          </button>
          <button
            type="button"
            disabled={
              rows.length === 0 ||
              commitMutation.isPending ||
              hasFieldErrors ||
              hasBlockingDuplicates
            }
            onClick={() => commitMutation.mutate()}
          >
            {commitMutation.isPending
              ? 'Importing…'
              : `Import ${rows.filter((r) => !r.duplicate).length} servers`}
          </button>
        </div>
      </div>
    </div>
  );
}
