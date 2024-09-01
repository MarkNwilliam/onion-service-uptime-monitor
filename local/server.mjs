import http from 'node:http';
import https from 'node:https';
import dns from 'node:dns/promises';
import { SocksProxyAgent } from 'socks-proxy-agent';
import { mkdir, readFile, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const PORT = Number(process.env.PORT || 8791);
const SERVICE = 'onion-service-uptime-monitor';
const VERSION = '1.0.0';
const TOR_SOCKS = process.env.TOR_SOCKS || 'socks5://127.0.0.1:9050';
const MAX_BODY_BYTES = 64 * 1024;
const MAX_EVENTS_PER_URL = 2000;
const HISTORY_FILE = path.join(path.dirname(fileURLToPath(import.meta.url)), 'history.json');
const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);
const BLOCK_LABELS = {
  'dns-block': 'DNS block',
  'timeout-drop': 'Timeout / dropped connection',
  'connection-reset': 'Connection reset',
  'tls-interception': 'TLS interception or certificate error',
  'http-block': 'HTTP-level block',
  'service-down': 'Service unavailable',
  ok: 'Reachable',
  unknown: 'Inconclusive',
};

let writeChain = Promise.resolve();

function classifyBlockType(evidence) {
  const codes = new Set(evidence.map((item) => item.code));
  let code = 'unknown';
  if (codes.has('tls-error')) code = 'tls-interception';
  else if (codes.has('dns-error') || codes.has('tor-dns-error')) code = 'dns-block';
  else if (codes.has('timeout') || codes.has('tor-timeout')) code = 'timeout-drop';
  else if (codes.has('reset') || codes.has('tor-reset')) code = 'connection-reset';
  else if (codes.has('http-block') || codes.has('tor-http-block')) code = 'http-block';
  else if (codes.has('http-error') || codes.has('tor-http-error')) code = 'service-down';
  else if (codes.has('http-ok') || codes.has('tor-http-ok')) code = 'ok';
  const confidence = code === 'unknown' ? 0.3 : code === 'ok' ? 0.95 : 0.8;
  return { code, label: BLOCK_LABELS[code], confidence };
}

function cleanMessage(message, host) {
  let out = String(message || '');
  out = out.replace(/https?:\/\/\S+/gi, '[url]');
  if (host) out = out.split(host).join('[host]');
  return out;
}

function errorKind(code, message) {
  const text = `${code} ${message}`.toUpperCase();
  if (/CERT|TLS|SSL|SELF_SIGNED|UNABLE_TO_VERIFY|UNSAFE/.test(text)) return 'tls-error';
  if (/TIMEOUT|ETIMEDOUT|ABORT/.test(text)) return 'timeout';
  if (/RESET|SOCKET|EPIPE|ECONNABORTED|CLOSED_PREMATURELY/.test(text)) return 'reset';
  if (/ENOTFOUND|EAI_AGAIN|ENODATA|DNS/.test(text)) return 'dns-error';
  return 'http-error';
}

function parseOnion(raw) {
  try {
    const parsed = new URL(raw);
    const host = parsed.hostname.toLowerCase();
    if (!/^(?:[a-z2-7]{16}|[a-z2-7]{56})\.onion$/.test(host)) return null;
    return `${parsed.protocol}//${host}${parsed.port ? `:${parsed.port}` : ''}${parsed.pathname}${parsed.search}${parsed.hash}`;
  } catch {
    return null;
  }
}

async function lookupHost(host) {
  const result = { host, addresses: [], error: null, skipped: true };
  if (host.endsWith('.onion')) {
    return result;
  }
  try {
    const records = await dns.lookup(host, { all: true });
    result.addresses = records.map((record) => record.address);
    result.skipped = false;
  } catch (err) {
    result.error = { code: String(err.code || 'DNS_ERROR'), message: cleanMessage(err.message, host) };
  }
  return result;
}

function normalizeSocksUrl(raw) {
  const value = typeof raw === 'string' && raw ? raw : TOR_SOCKS;
  try {
    const parsed = new URL(value);
    if (parsed.protocol === 'socks5h:') parsed.protocol = 'socks5:';
    return parsed.href;
  } catch {
    return value;
  }
}

function requestOnce(currentUrl, { agent, timeoutMs }) {
  return new Promise((resolve, reject) => {
    const parsed = new URL(currentUrl);
    const client = parsed.protocol === 'https:' ? https : http;
    const options = {
      method: 'GET',
      timeout: timeoutMs,
      headers: {
        Host: parsed.host,
        'User-Agent': `${SERVICE}/${VERSION} local-check`,
        Accept: '*/*',
      },
    };
    if (agent) {
      options.agent = agent;
      options.lookup = (host, lookupOptions, callback) => callback(null, host);
    }
    const req = client.request(parsed, options, (res) => {
      res.on('error', () => {});
      res.resume();
      resolve({
        status: res.statusCode ?? null,
        statusText: res.statusMessage || '',
        url: parsed.href,
        location: res.headers.location,
      });
    });
    req.on('timeout', () => req.destroy(Object.assign(new Error('ETIMEDOUT'), { code: 'ETIMEDOUT' })));
    req.on('error', reject);
    req.end();
  });
}

async function checkOverTor(rawUrl, timeoutMs) {
  const started = Date.now();
  const evidence = [];
  const parsed = new URL(rawUrl);
  const host = parsed.hostname;
  let currentUrl = parsed.href;
  let finalUrl = currentUrl;
  let status = null;
  let statusText = '';
  let tlsError = null;
  let timeout = false;
  let error = null;
  let agent = null;

  try {
    agent = new SocksProxyAgent(normalizeSocksUrl(TOR_SOCKS));
  } catch (err) {
    error = { code: 'BAD_PROXY', message: cleanMessage(err.message, host) };
  }

  if (!error) {
    try {
      for (let redirects = 0; redirects <= 5; redirects += 1) {
        const response = await requestOnce(currentUrl, { agent, timeoutMs });
        status = response.status;
        statusText = response.statusText;
        finalUrl = response.url;
        if (response.location && REDIRECT_STATUSES.has(status)) {
          currentUrl = new URL(response.location, finalUrl).href;
          continue;
        }
        break;
      }
      const code = status === 403 || status === 451 ? 'http-block' : status >= 500 ? 'http-error' : 'http-ok';
      evidence.push({ code: `tor-${code}`, detail: `HTTP ${status ?? 'unknown'} via tor` });
    } catch (err) {
      const code = String(err.code || err.cause?.code || (String(err.message || '').match(/\b[A-Z][A-Z0-9_]{2,}\b/) || [])[0] || err.name || 'UNKNOWN').toUpperCase();
      const message = cleanMessage(err.message, host);
      const kind = errorKind(code, message);
      timeout = kind === 'timeout';
      if (kind === 'tls-error') tlsError = `${code}: ${message}`;
      evidence.push({ code: `tor-${kind}`, detail: `${code} via tor: ${message}` });
      error = `${code}: ${message}`;
    } finally {
      agent?.destroy?.();
    }
  } else {
    error = `${error.code}: ${error.message}`;
    evidence.push({ code: 'tor-http-error', detail: `Invalid proxy configuration: ${error}` });
  }

  const blockType = classifyBlockType(evidence);
  return {
    ok: status !== null && status < 400 && !error,
    status,
    statusText,
    finalUrl,
    tlsError,
    timeout,
    elapsedMs: Date.now() - started,
    error,
    evidence,
    blockType,
  };
}

async function loadHistory() {
  try {
    const parsed = JSON.parse(await readFile(HISTORY_FILE, 'utf8'));
    return parsed && typeof parsed === 'object' ? parsed : {};
  } catch {
    return {};
  }
}

async function saveHistory(data) {
  await mkdir(path.dirname(HISTORY_FILE), { recursive: true });
  await writeFile(HISTORY_FILE, JSON.stringify(data, null, 2));
}

function withHistory(fn) {
  const run = writeChain.then(async () => {
    const data = await loadHistory();
    const result = await fn(data);
    await saveHistory(data);
    return result;
  });
  writeChain = run.catch(() => {});
  return run;
}

function send(res, status, payload, extraHeaders = {}) {
  const body = typeof payload === 'string' ? payload : JSON.stringify(payload);
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': Buffer.byteLength(body),
    'access-control-allow-origin': '*',
    'access-control-allow-methods': 'GET,POST,OPTIONS',
    'access-control-allow-headers': 'Content-Type',
    ...extraHeaders,
  });
  res.end(body);
}

function readJson(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > MAX_BODY_BYTES) {
        reject(Object.assign(new Error('Request body too large'), { status: 413 }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (!chunks.length) {
        resolve({});
        return;
      }
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')));
      } catch {
        reject(Object.assign(new Error('Invalid JSON body'), { status: 400 }));
      }
    });
    req.on('error', reject);
  });
}

function csvCell(value) {
  const text = String(value ?? '');
  return /[",\r\n]/.test(text) ? `"${text.replace(/"/g, '""')}"` : text;
}

function csvReport(events) {
  const rows = ['timestamp,url,ok,status,elapsedMs,blockType,error'];
  for (const event of events) {
    rows.push([
      csvCell(event.timestamp),
      csvCell(event.url),
      csvCell(event.ok),
      csvCell(event.status),
      csvCell(event.elapsedMs),
      csvCell(event.blockType),
      csvCell(event.error),
    ].join(','));
  }
  return `${rows.join('\n')}\n`;
}

function markdownReport(label, events) {
  const first = events[0]?.timestamp || 'n/a';
  const last = events[events.length - 1]?.timestamp || 'n/a';
  const successes = events.filter((event) => event.ok).length;
  const uptime = events.length ? ((successes / events.length) * 100).toFixed(1) : '0.0';
  const average = events.length ? Math.round(events.reduce((sum, event) => sum + event.elapsedMs, 0) / events.length) : 0;
  const failures = events.filter((event) => !event.ok);
  const cell = (value) => String(value ?? '—').replace(/\|/g, '\\|');
  return [
    '# Onion service uptime report',
    '',
    `- Service: \`${cell(label || 'all monitored services')}\``,
    `- Period: ${first} to ${last}`,
    `- Samples: ${events.length}`,
    `- Uptime: ${uptime}% (${successes}/${events.length})`,
    `- Average response time: ${average} ms`,
    `- Failures: ${failures.length}`,
    '',
    '## Failures',
    '',
    '| Timestamp | Status | Block type | Error |',
    '| --- | --- | --- | --- |',
    ...failures.map((event) => `| ${cell(event.timestamp)} | ${cell(event.status)} | ${cell(event.blockType)} | ${cell(event.error)} |`),
    '',
  ].join('\n');
}

const server = http.createServer(async (req, res) => {
  const method = req.method || 'GET';
  const url = new URL(req.url || '/', `http://localhost:${PORT}`);
  const pathname = url.pathname;

  if (method === 'OPTIONS') {
    res.writeHead(204, {
      'access-control-allow-origin': '*',
      'access-control-allow-methods': 'GET,POST,OPTIONS',
      'access-control-allow-headers': 'Content-Type',
      'access-control-max-age': '600',
    });
    res.end();
    return;
  }

  if (method === 'GET' && pathname === '/health') {
    send(res, 200, { ok: true, service: SERVICE, torSocks: TOR_SOCKS, version: VERSION });
    return;
  }

  if (method === 'POST' && pathname === '/check') {
    try {
      const body = await readJson(req);
      const target = parseOnion(typeof body.url === 'string' ? body.url : '');
      if (!target) {
        send(res, 200, { ok: false, error: 'Provide a valid v2 or v3 .onion URL' });
        return;
      }
      const timeoutMs = Math.min(60000, Math.max(1000, Number(body.timeoutMs) || 8000));
      const dnsInfo = await lookupHost(new URL(target).hostname);
      const result = await checkOverTor(target, timeoutMs);
      const event = {
        timestamp: new Date().toISOString(),
        url: target,
        ok: result.ok,
        status: result.status,
        elapsedMs: result.elapsedMs,
        blockType: result.blockType.code,
        error: result.error,
      };
      await withHistory((data) => {
        const list = Array.isArray(data[target]) ? data[target] : [];
        list.push(event);
        data[target] = list.slice(-MAX_EVENTS_PER_URL);
      });
      send(res, 200, { ...result, dns: dnsInfo, event });
    } catch (err) {
      send(res, err.status || 200, { ok: false, error: err.message || 'Check failed' });
    }
    return;
  }

  if (method === 'GET' && ['/history', '/export.csv', '/export.md'].includes(pathname)) {
    const requested = url.searchParams.get('url') || '';
    const target = requested ? parseOnion(requested) : '';
    if (requested && !target) {
      send(res, 400, { ok: false, error: 'Provide a valid .onion URL in the url parameter' });
      return;
    }
    const data = await loadHistory();
    let events;
    if (target) {
      events = Array.isArray(data[target]) ? data[target] : [];
    } else {
      events = Object.values(data).flatMap((list) => (Array.isArray(list) ? list : []));
    }

    if (pathname === '/history') {
      send(res, 200, { ok: true, url: target || null, events });
      return;
    }
    if (pathname === '/export.csv') {
      send(res, 200, csvReport(events), {
        'content-type': 'text/csv; charset=utf-8',
        'content-disposition': 'attachment; filename="onion-uptime.csv"',
      });
      return;
    }
    send(res, 200, markdownReport(target, events), {
      'content-type': 'text/markdown; charset=utf-8',
      'content-disposition': 'attachment; filename="onion-uptime.md"',
    });
    return;
  }

  send(res, 404, { ok: false, error: 'Not found' });
});

server.listen(PORT, () => {
  console.log(`${SERVICE} local helper listening on http://localhost:${PORT}`);
});
