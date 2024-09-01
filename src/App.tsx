import { useCallback, useEffect, useState } from 'react';

const API_BASE = 'http://localhost:8791';

interface HistoryEvent {
  timestamp: string;
  url: string;
  ok: boolean;
  status: number | null;
  elapsedMs: number;
  blockType: string;
  error: string | null;
}

interface CheckResponse {
  ok: boolean;
  status: number | null;
  elapsedMs: number;
  blockType: { code: string; label: string };
  error: string | null;
  event: HistoryEvent;
}

interface HistoryResponse {
  ok: boolean;
  events: HistoryEvent[];
}

function isOnionUrl(raw: string) {
  try {
    const host = new URL(raw).hostname.toLowerCase();
    return /^(?:[a-z2-7]{16}|[a-z2-7]{56})\.onion$/.test(host);
  } catch {
    return false;
  }
}

export default function App() {
  const [url, setUrl] = useState('http://exampleonionaddressexampleonionaddressexampleonionaddres.onion/');
  const [intervalSec, setIntervalSec] = useState(30);
  const [timeoutMs, setTimeoutMs] = useState(8000);
  const [events, setEvents] = useState<HistoryEvent[]>([]);
  const [monitoring, setMonitoring] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState('');
  const [online, setOnline] = useState<boolean | null>(null);

  useEffect(() => {
    fetch(`${API_BASE}/health`)
      .then((response) => response.json())
      .then((data: { ok?: boolean }) => setOnline(Boolean(data.ok)))
      .catch(() => setOnline(false));
  }, []);

  const poll = useCallback(async () => {
    setBusy(true);
    try {
      const response = await fetch(`${API_BASE}/check`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url, timeoutMs }),
      });
      const data = (await response.json()) as CheckResponse & { error?: string };
      if (!response.ok) throw new Error(data.error || `Helper returned ${response.status}`);
      const historyResponse = await fetch(`${API_BASE}/history?url=${encodeURIComponent(url)}`);
      const history = (await historyResponse.json()) as HistoryResponse;
      setEvents(history.events || []);
      setError('');
      setOnline(true);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : String(cause));
    } finally {
      setBusy(false);
    }
  }, [url, timeoutMs]);

  useEffect(() => {
    if (!monitoring) return;
    const id = window.setInterval(() => void poll(), Math.max(5, intervalSec) * 1000);
    return () => window.clearInterval(id);
  }, [monitoring, intervalSec, poll]);

  const successes = events.filter((event) => event.ok).length;
  const uptime = events.length ? (successes / events.length) * 100 : 0;
  const average = events.length ? Math.round(events.reduce((sum, event) => sum + event.elapsedMs, 0) / events.length) : 0;
  const lastFailure = [...events].reverse().find((event) => !event.ok) || null;
  const recent = events.slice(-24);
  const slowest = Math.max(1, ...recent.map((event) => event.elapsedMs));

  async function download(kind: 'csv' | 'md') {
    if (!isOnionUrl(url)) {
      setError('Enter a valid .onion URL before exporting.');
      return;
    }
    try {
      const response = await fetch(`${API_BASE}/export.${kind}?url=${encodeURIComponent(url)}`);
      if (!response.ok) throw new Error(`Helper returned ${response.status}`);
      const blob = await response.blob();
      const link = document.createElement('a');
      link.href = URL.createObjectURL(blob);
      link.download = `onion-uptime.${kind}`;
      document.body.appendChild(link);
      link.click();
      link.remove();
      URL.revokeObjectURL(link.href);
      setError('');
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : String(cause));
    }
  }

  return (
    <div className="app">
      <header>
        <div className="brand">
          <div className="brand-mark" aria-hidden="true">UM</div>
          <div>
            <h1>Onion Service Uptime Monitor</h1>
            <p className="tagline">Poll a .onion service through Tor and keep local uptime history.</p>
          </div>
        </div>
        <div className={`status ${online ? 'online' : ''}`} role="status">
          {online === null ? 'Checking local helper…' : online ? 'Local helper connected' : 'Local helper offline'}
        </div>
      </header>

      {online === false && (
        <div className="notice" role="alert">
          <strong>Local helper unreachable.</strong> From the repository root run <code>node local/server.mjs</code>, then reload. The helper listens on <code>{API_BASE}</code>.
        </div>
      )}

      <div className="grid">
        <section className="card">
          <h2>Monitor settings</h2>
          <p className="card-sub">Checks are written to <code>local/history.json</code> by the helper.</p>
          <form
            onSubmit={(event) => {
              event.preventDefault();
              if (!isOnionUrl(url)) {
                setError('Enter a valid v2 or v3 .onion URL.');
                return;
              }
              if (!monitoring) {
                setMonitoring(true);
                void poll();
              }
            }}
          >
            <label className="field" htmlFor="service-url">
              <span>Onion service URL</span>
              <input id="service-url" className="mono" value={url} onChange={(event) => setUrl(event.target.value)} required />
            </label>
            <label className="field" htmlFor="interval">
              <span>Poll interval (seconds, minimum 5)</span>
              <input id="interval" type="number" min={5} max={3600} step={5} value={intervalSec} onChange={(event) => setIntervalSec(Number(event.target.value))} />
            </label>
            <label className="field" htmlFor="timeout">
              <span>Timeout (ms)</span>
              <input id="timeout" type="number" min={1000} max={60000} step={500} value={timeoutMs} onChange={(event) => setTimeoutMs(Number(event.target.value))} />
            </label>
            <div className="btn-row">
              <button type="submit" disabled={monitoring}>{monitoring ? 'Monitoring…' : 'Start monitor'}</button>
              <button type="button" className="secondary" disabled={!monitoring} onClick={() => setMonitoring(false)}>Stop monitor</button>
              <button type="button" className="secondary" disabled={busy || monitoring} onClick={() => void poll()}>Check once</button>
            </div>
          </form>
          {error && <p className="error-note" role="alert">{error}</p>}
        </section>

        <section className="card">
          <h2>Overview</h2>
          <p className="card-sub">Based on <span className="mono">{events.length}</span> stored samples for this service.</p>
          <div className="stats">
            <div className="stat">
              <span>Uptime</span>
              <strong>{uptime.toFixed(1)}%</strong>
              <small>{successes}/{events.length} successful</small>
            </div>
            <div className="stat">
              <span>Average</span>
              <strong>{average} ms</strong>
              <small>per response</small>
            </div>
            <div className="stat">
              <span>Last failure</span>
              <strong>{lastFailure ? new Date(lastFailure.timestamp).toLocaleTimeString() : '—'}</strong>
              <small>{lastFailure?.blockType || 'none recorded'}</small>
            </div>
            <div className="stat">
              <span>Status</span>
              <strong>{monitoring ? 'Live' : 'Idle'}</strong>
              <small>{monitoring ? `${Math.max(5, intervalSec)}s interval` : 'not polling'}</small>
            </div>
          </div>
          <h2>Response time</h2>
          <p className="card-sub">Most recent samples; red bars are failures.</p>
          {recent.length === 0 ? (
            <div className="empty">No samples yet.</div>
          ) : (
            <div className="spark" role="img" aria-label={`Response times for the last ${recent.length} samples`}>
              {recent.map((event, index) => (
                <span
                  key={`${event.timestamp}-${index}`}
                  className={event.ok ? '' : 'fail'}
                  style={{ height: `${Math.max(6, (event.elapsedMs / slowest) * 100)}%` }}
                  title={`${event.timestamp} · ${event.elapsedMs} ms · ${event.ok ? 'up' : 'down'}`}
                />
              ))}
            </div>
          )}
          <div className="btn-row">
            <button type="button" className="secondary" disabled={!events.length} onClick={() => void download('csv')}>Export CSV</button>
            <button type="button" className="secondary" disabled={!events.length} onClick={() => void download('md')}>Export Markdown</button>
          </div>
        </section>

        <section className="card span-all">
          <h2>Live event log</h2>
          <p className="card-sub">Newest events first, read from the local helper history.</p>
          {events.length === 0 ? (
            <div className="empty">No events yet. Start the monitor or run a single check.</div>
          ) : (
            <div className="table-wrap">
              <table>
                <thead>
                  <tr>
                    <th>Timestamp</th>
                    <th>Status</th>
                    <th>Elapsed</th>
                    <th>Block type</th>
                    <th>Error</th>
                  </tr>
                </thead>
                <tbody>
                  {[...events].reverse().map((event, index) => (
                    <tr key={`${event.timestamp}-${index}`}>
                      <td className="mono">{new Date(event.timestamp).toLocaleString()}</td>
                      <td className="mono">{event.status ?? '—'}</td>
                      <td className="mono">{event.elapsedMs} ms</td>
                      <td><span className={event.ok ? 'pill ok' : 'pill bad'}>{event.blockType}</span></td>
                      <td className="mono">{event.error || '—'}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </section>
      </div>

      <footer>All history stays on the machine running the helper; the Pages build is static only.</footer>
    </div>
  );
}
