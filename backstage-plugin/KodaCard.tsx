/**
 * koda Backstage Plugin
 * 
 * Shows koda code review findings, trends, and worst files in the
 * Backstage Service Catalog. Install in your Backstage instance.
 * 
 * Installation:
 *   cd packages/app
 *   yarn add @company/backstage-plugin-koda
 * 
 *   // In packages/app/src/components/catalog/EntityPage.tsx
 *   import { KodaCard } from '@company/backstage-plugin-koda';
 *   // Add to entityPage: <EntitySwitch.Case><KodaCard /></EntitySwitch.Case>
 * 
 * Configuration (app-config.yaml):
 *   koda:
 *     apiUrl: http://koda-api.internal:8000
 */

import React, { useEffect, useState } from 'react';

// Types
interface KodaSummary {
  critical: number;
  warning: number;
  suggestion: number;
  files: number;
  last_run: string;
  trend: 'improving' | 'worsening' | 'stable';
}

interface WorstFile {
  filepath: string;
  n_critical: number;
  n_warning: number;
}

// Simple fetch hook
function useKoda(apiUrl: string) {
  const [summary, setSummary] = useState<KodaSummary | null>(null);
  const [worst, setWorst] = useState<WorstFile[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const load = async () => {
      try {
        const [runsResp, worstResp] = await Promise.all([
          fetch(`${apiUrl}/runs?limit=1`),
          fetch(`${apiUrl}/worst?limit=5`),
        ]);
        const runs  = await runsResp.json();
        const worst = await worstResp.json();

        if (runs.length > 0) {
          const run = runs[0];
          setSummary({
            critical:   run.n_critical || 0,
            warning:    run.n_warning  || 0,
            suggestion: run.n_suggestion || 0,
            files:      run.file_count || 0,
            last_run:   run.ts || '',
            trend:      'stable',
          });
        }
        setWorst(worst);
      } catch (e) {
        setError(String(e));
      } finally {
        setLoading(false);
      }
    };
    load();
  }, [apiUrl]);

  return { summary, worst, loading, error };
}

// Main card component
export function KodaCard({ apiUrl = 'http://localhost:8000' }: { apiUrl?: string }) {
  const { summary, worst, loading, error } = useKoda(apiUrl);

  const styles = {
    card: {
      fontFamily: 'monospace',
      background: '#1a1d27',
      color: '#e8eaf0',
      borderRadius: '8px',
      padding: '16px',
      border: '1px solid #2e3250',
    } as React.CSSProperties,
    title: { color: '#f5c842', marginBottom: '12px', fontSize: '14px', fontWeight: 'bold' },
    stat: { display: 'flex', justifyContent: 'space-between', marginBottom: '4px' },
    crit: { color: '#ef4444', fontWeight: 'bold' },
    warn: { color: '#f59e0b' },
    sugg: { color: '#3b82f6' },
    dim:  { color: '#6b7280', fontSize: '11px' },
    row:  { display: 'flex', justifyContent: 'space-between', marginBottom: '2px', fontSize: '12px' },
  };

  if (loading) return <div style={styles.card}><div style={styles.dim}>Loading koda data…</div></div>;
  if (error)   return <div style={styles.card}><div style={styles.dim}>koda API unreachable: {error}</div></div>;
  if (!summary) return <div style={styles.card}><div style={styles.dim}>No review runs yet.</div></div>;

  return (
    <div style={styles.card}>
      <div style={styles.title}>⬡ koda Code Review</div>

      {/* Summary stats */}
      <div style={styles.stat}>
        <span style={styles.crit}>{summary.critical} critical</span>
        <span style={styles.warn}>{summary.warning} warnings</span>
        <span style={styles.sugg}>{summary.suggestion} suggestions</span>
      </div>
      <div style={styles.dim}>{summary.files} files · {new Date(summary.last_run).toLocaleDateString()}</div>

      {/* Worst files */}
      {worst.length > 0 && (
        <>
          <div style={{ ...styles.dim, marginTop: '12px', marginBottom: '4px' }}>WORST FILES</div>
          {worst.slice(0, 3).map((w, i) => (
            <div key={i} style={styles.row}>
              <span style={{ color: '#e8eaf0', maxWidth: '200px', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                {w.filepath.split('/').slice(-2).join('/')}
              </span>
              <span style={styles.crit}>{w.n_critical}🔴</span>
            </div>
          ))}
        </>
      )}

      {/* Link to dashboard */}
      <div style={{ marginTop: '12px' }}>
        <a href={apiUrl.replace(':8000', ':7777')} target="_blank" rel="noreferrer"
           style={{ color: '#f5c842', fontSize: '11px', textDecoration: 'none' }}>
          Open Dashboard →
        </a>
      </div>
    </div>
  );
}

export default KodaCard;
