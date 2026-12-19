import http from 'node:http';
import https from 'node:https';
import { lookup } from 'node:dns/promises';
import { isIP } from 'node:net';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import crypto from 'node:crypto';
import { pipeline } from 'node:stream/promises';

const ROOT = path.dirname(fileURLToPath(import.meta.url));
const PUBLIC = path.join(ROOT, 'public');
const PORT = Number(process.env.PORT || 3000);
const PASSWORD = process.env.ACCESS_PASSWORD || '';
const SECRET = process.env.SESSION_SECRET || (process.env.NODE_ENV === 'production' ? '' : crypto.randomBytes(32).toString('hex'));
const MAX_URL_LENGTH = 8192;
const MAX_REDIRECTS = 6;
const HEADER_TIMEOUT_MS = 30_000;
const BODY_IDLE_TIMEOUT_MS = 5 * 60_000;
const SESSION_MS = 12 * 60 * 60 * 1000;
const MAX_ACTIVE_DOWNLOADS = 3;
const activeDownloads = new Set();
const loginAttempts = new Map();

if (process.env.NODE_ENV === 'production' && (!PASSWORD || PASSWORD.length < 12 || !SECRET || SECRET.length < 32)) {
  console.error('Production requires ACCESS_PASSWORD (12+ characters) and SESSION_SECRET (32+ characters).');
  process.exit(1);
}

function json(res, status, data, extra = {}) {
  if (res.headersSent) return;
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
    'referrer-policy': 'no-referrer',
    ...extra,
  });
  res.end(JSON.stringify(data));
}
function escapeHtml(text) {
  return String(text).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}
function wantsHtml(req) {
  const dest = req.headers['sec-fetch-dest'];
  return dest === 'document' || (dest === undefined && String(req.headers.accept || '').includes('text/html'));
}
function errorPage(res, status, message) {
  if (res.headersSent) return;
  res.writeHead(status, { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' });
  res.end(`<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="color-scheme" content="light dark"><title>LinkDrop</title><style>
body{margin:0;min-height:100vh;display:grid;place-items:center;padding:24px;background:#f4f3ed;color:#1d2721;font:15px/1.55 system-ui,-apple-system,"Segoe UI",sans-serif}
.card{max-width:440px;padding:28px;border-radius:18px;background:#fffefa;border:1px solid #dedfd6;box-shadow:0 24px 60px -28px rgba(36,92,66,.35)}
h1{font-size:20px;margin:0 0 8px;letter-spacing:-.4px}p{margin:0 0 20px;color:#5f685f;overflow-wrap:anywhere}
a{display:inline-block;padding:12px 20px;border-radius:12px;background:#244b3b;color:#fff;text-decoration:none;font-weight:650}
@media(prefers-color-scheme:dark){body{background:#0c1310;color:#e8efe9}.card{background:#141e19;border-color:#25322b}p{color:#93a198}a{background:#2f7a5a}}
</style></head><body><div class="card"><h1>Download could not start</h1><p>${escapeHtml(message)}</p><a href="/" onclick="if(history.length>1){history.back();return false}">Back to LinkDrop</a></div></body></html>`);
}
function fail(req, res, status, message) {
  return wantsHtml(req) ? errorPage(res, status, message) : json(res, status, { error: message });
}
function safeEqual(a, b) {
  // Hash both sides first so comparison is constant-time and does not leak length.
  const x = crypto.createHash('sha256').update(String(a)).digest();
  const y = crypto.createHash('sha256').update(String(b)).digest();
  return crypto.timingSafeEqual(x, y);
}
function signature(value) { return crypto.createHmac('sha256', SECRET).update(value).digest('hex'); }
function makeCookie() {
  const expiry = String(Date.now() + SESSION_MS);
  return `${expiry}.${signature(expiry)}`;
}
function secureRequest(req) {
  return String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim().toLowerCase() === 'https' || Boolean(req.socket.encrypted);
}
function hasSession(req) {
  if (!PASSWORD) return process.env.NODE_ENV !== 'production';
  const raw = (req.headers.cookie || '').split(';').map(v => v.trim()).find(v => v.startsWith('ld_session='))?.slice('ld_session='.length);
  if (!raw) return false;
  const [expiry, sig, extra] = raw.split('.');
  return !extra && /^\d+$/.test(expiry || '') && Number(expiry) > Date.now() && safeEqual(signature(expiry), sig || '');
}
function parseUrl(raw) {
  if (typeof raw !== 'string' || raw.length > MAX_URL_LENGTH) throw new Error('Enter a valid URL.');
  let u;
  try { u = new URL(raw); } catch { throw new Error('That does not look like a valid URL.'); }
  if (!['http:', 'https:'].includes(u.protocol)) throw new Error('Only HTTP and HTTPS links are supported.');
  if (u.username || u.password) throw new Error('URLs containing embedded usernames or passwords are not supported.');
  if (!u.hostname) throw new Error('The URL needs a hostname.');
  return u;
}
function ipv4Blocked(ip) {
  const p = ip.split('.').map(Number);
  if (p.length !== 4 || p.some(n => !Number.isInteger(n) || n < 0 || n > 255)) return true;
  const [a, b, c] = p;
  return a === 0 || a === 10 || a === 127 || a >= 224 ||
    (a === 100 && b >= 64 && b <= 127) || (a === 169 && b === 254) ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && (b === 0 || b === 168)) || (a === 192 && b === 0 && c === 2) ||
    (a === 198 && (b === 18 || b === 19 || (b === 51 && c === 100))) ||
    (a === 203 && b === 0 && c === 113);
}
function ipv6Words(ip) {
  let s = ip.toLowerCase().split('%')[0];
  if (s.includes('.')) {
    const i = s.lastIndexOf(':'); const v4 = s.slice(i + 1);
    if (isIP(v4) !== 4) return null;
    const p = v4.split('.').map(Number);
    s = `${s.slice(0, i)}:${((p[0] << 8) | p[1]).toString(16)}:${((p[2] << 8) | p[3]).toString(16)}`;
  }
  const halves = s.split('::');
  if (halves.length > 2) return null;
  const left = halves[0] ? halves[0].split(':') : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  const fill = 8 - left.length - right.length;
  if ((halves.length === 1 && fill !== 0) || (halves.length === 2 && fill < 1)) return null;
  const parts = [...left, ...Array(fill).fill('0'), ...right];
  if (parts.length !== 8 || parts.some(x => !/^[0-9a-f]{1,4}$/.test(x))) return null;
  return parts.map(x => parseInt(x, 16));
}
function ipv6Blocked(ip) {
  const w = ipv6Words(ip);
  if (!w) return true;
  // Permit only globally-routable 2000::/3 unicast; block mapped, loopback,
  // link-local, unique-local, multicast, documentation and transition ranges.
  const globalUnicast = (w[0] & 0xe000) === 0x2000;
  if (!globalUnicast) return true;
  if (w[0] === 0x2001 && (w[1] === 0x0db8 || (w[1] & 0xfff0) === 0x0010)) return true;
  if (w[0] === 0x2001 && w[1] === 0) return true; // Teredo
  if (w[0] === 0x3fff && (w[1] & 0xf000) === 0) return true; // documentation (3fff::/20)
  if (w[0] === 0x2002) return true; // 6to4
  return false;
}
function blockedAddress(address, family) {
  return family === 4 ? ipv4Blocked(address) : ipv6Blocked(address);
}
async function resolvePublic(hostname) {
  const host = hostname.replace(/^\[|\]$/g, '').toLowerCase();
  if (host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.local') || host.endsWith('.internal')) {
    throw new Error('Private and local network addresses are blocked.');
  }
  const literalFamily = isIP(host);
  let records;
  if (literalFamily) records = [{ address: host, family: literalFamily }];
  else {
    try { records = await lookup(host, { all: true, verbatim: true }); }
    catch { throw new Error('The host could not be resolved.'); }
  }
  if (!records.length || records.some(r => blockedAddress(r.address, r.family))) {
    throw new Error('This host resolves to a private or restricted network address.');
  }
  // Pin the exact validated DNS answers to the socket. The connection does not
  // perform a second DNS lookup, preventing DNS-rebinding between check and connect.
  return records;
}
function requestOnce(url, method, headers, records) {
  return new Promise((resolve, reject) => {
    const transport = url.protocol === 'https:' ? https : http;
    let settled = false;
    const pinnedLookup = (_hostname, options, callback) => {
      if (options?.all) callback(null, records);
      else callback(null, records[0].address, records[0].family);
    };
    const agent = url.protocol === 'https:'
      ? new https.Agent({ keepAlive: false, lookup: pinnedLookup })
      : new http.Agent({ keepAlive: false, lookup: pinnedLookup });
    const req = transport.request(url, {
      method,
      headers,
      agent,
      servername: isIP(url.hostname.replace(/^\[|\]$/g, '')) ? undefined : url.hostname,
      timeout: HEADER_TIMEOUT_MS,
    }, response => {
      settled = true;
      clearTimeout(headerTimer);
      req.setTimeout(0);
      response.once('end', () => agent.destroy());
      response.once('close', () => agent.destroy());
      response.once('error', () => agent.destroy());
      resolve(response);
    });
    const headerTimer = setTimeout(() => req.destroy(new Error('The source took too long to respond.')), HEADER_TIMEOUT_MS);
    headerTimer.unref?.();
    req.once('timeout', () => req.destroy(new Error('The source took too long to respond.')));
    req.once('error', error => {
      clearTimeout(headerTimer); agent.destroy();
      if (!settled) reject(error);
    });
    req.end();
  });
}
async function upstream(raw, method, extraHeaders = {}) {
  let current = parseUrl(raw);
  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    const records = await resolvePublic(current.hostname);
    const headers = {
      'user-agent': extraHeaders['user-agent'] || 'LinkDrop/2.0 (+personal file relay)',
      'accept': '*/*',
      'accept-encoding': 'identity',
      ...extraHeaders,
    };
    const response = await requestOnce(current, method, headers, records);
    if ([301, 302, 303, 307, 308].includes(response.statusCode)) {
      const location = response.headers.location;
      response.resume();
      if (!location || hop === MAX_REDIRECTS) throw new Error('The source redirected too many times or returned an invalid redirect.');
      current = parseUrl(new URL(location, current).href);
      continue;
    }
    return { response, finalUrl: current };
  }
  throw new Error('Unable to reach the file.');
}
function filenameFrom(headers, url) {
  const cd = headers['content-disposition'] || '';
  const star = cd.match(/filename\*\s*=\s*UTF-8''([^;]+)/i);
  const plain = cd.match(/filename\s*=\s*(?:"([^"]*)"|([^;]*))/i);
  let name;
  try { name = star ? decodeURIComponent(star[1].trim()) : (plain?.[1] || plain?.[2] || '').trim(); } catch { name = ''; }
  if (!name) name = path.posix.basename(url.pathname) || 'download';
  name = name.replace(/[\\/:*?"<>|\x00-\x1f\x7f]/g, '_').replace(/^\.+$/, '').trim().slice(0, 180);
  return name || 'download';
}
function htmlResponse(response) {
  const type = String(response.headers['content-type'] || '').toLowerCase();
  return type.includes('text/html') || type.includes('application/xhtml');
}
function isSuccess(response) { return (response.statusCode >= 200 && response.statusCode < 300); }
async function readJson(req) {
  const chunks = []; let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > 12_000) throw new Error('Request too large.');
    chunks.push(chunk);
  }
  try { return JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}'); }
  catch { throw new Error('Invalid request body.'); }
}
function clientKey(req) { return String(req.headers['x-forwarded-for'] || req.socket.remoteAddress || 'unknown').split(',').at(-1).trim(); }
const LOGIN_WINDOW_MS = 15 * 60_000;
const MAX_LOGIN_FAILURES = 10;
function loginEntry(req) {
  const key = clientKey(req); const now = Date.now();
  let item = loginAttempts.get(key);
  if (!item || now > item.reset) { item = { count: 0, reset: now + LOGIN_WINDOW_MS }; loginAttempts.set(key, item); }
  return item;
}
function loginLimited(req) { return loginEntry(req).count >= MAX_LOGIN_FAILURES; }
function recordLoginFailure(req) { loginEntry(req).count++; }
function clearLoginFailures(req) { loginAttempts.delete(clientKey(req)); }
setInterval(() => {
  const now = Date.now();
  for (const [key, item] of loginAttempts) if (now > item.reset) loginAttempts.delete(key);
}, 10 * 60_000).unref();
function requestLooksCrossSite(req) { return req.headers['sec-fetch-site'] === 'cross-site'; }
function addIdleTimeout(upstreamResponse) {
  if (upstreamResponse.socket) upstreamResponse.socket.setTimeout(BODY_IDLE_TIMEOUT_MS, () => upstreamResponse.destroy(new Error('The source stopped sending data.')));
}

async function handle(req, res) {
  const base = `http://${req.headers.host || 'localhost'}`;
  let url;
  try { url = new URL(req.url, base); } catch { return json(res, 400, { error: 'Bad request.' }); }
  res.setHeader('x-content-type-options', 'nosniff');
  res.setHeader('referrer-policy', 'no-referrer');
  res.setHeader('x-frame-options', 'DENY');
  res.setHeader('content-security-policy', "default-src 'none'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'");
  res.setHeader('permissions-policy', 'camera=(), microphone=(), geolocation=()');
  if (secureRequest(req)) res.setHeader('strict-transport-security', 'max-age=15552000');

  if (req.method === 'GET' && url.pathname === '/health') return json(res, 200, { ok: true });

  if (url.pathname === '/api/session' && req.method === 'GET') {
    return json(res, 200, { authenticated: hasSession(req), passwordRequired: Boolean(PASSWORD) });
  }
  if (url.pathname === '/api/session' && req.method === 'DELETE') {
    if (requestLooksCrossSite(req)) return json(res, 403, { error: 'Request rejected.' });
    const secure = secureRequest(req) ? '; Secure' : '';
    return json(res, 200, { ok: true }, { 'set-cookie': `ld_session=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0${secure}` });
  }
  if (url.pathname === '/api/session' && req.method === 'POST') {
    if (requestLooksCrossSite(req)) return json(res, 403, { error: 'Request rejected.' });
    if (loginLimited(req)) return json(res, 429, { error: 'Too many attempts. Try again in 15 minutes.' });
    try {
      const body = await readJson(req);
      if (PASSWORD && !safeEqual(body.password || '', PASSWORD)) { recordLoginFailure(req); return json(res, 401, { error: 'Incorrect password.' }); }
      clearLoginFailures(req);
      const secure = secureRequest(req) ? '; Secure' : '';
      return json(res, 200, { ok: true }, { 'set-cookie': `ld_session=${makeCookie()}; HttpOnly; SameSite=Lax; Path=/; Max-Age=${SESSION_MS / 1000}${secure}` });
    } catch (error) { return json(res, 400, { error: error.message || 'Could not sign in.' }); }
  }

  if (url.pathname.startsWith('/api/')) {
    if (!hasSession(req)) return fail(req, res, 401, 'Unlock LinkDrop first.');
    if (requestLooksCrossSite(req)) return json(res, 403, { error: 'Cross-site requests are blocked.' });

    if (url.pathname === '/api/inspect' && req.method === 'POST') {
      try {
        const body = await readJson(req); const target = parseUrl(body.url);
        const ua = req.headers['user-agent'] || 'LinkDrop/2.0';
        const head = await upstream(target.href, 'HEAD', { 'user-agent': ua });
        head.response.resume();
        const headOk = isSuccess(head.response);
        const lacksUsefulMetadata = !head.response.headers['content-length'] || !head.response.headers['accept-ranges'];
        let probe = null;
        if ([403, 405, 501].includes(head.response.statusCode) || lacksUsefulMetadata) {
          try {
            probe = await upstream(target.href, 'GET', { range: 'bytes=0-0', 'user-agent': ua });
            probe.response.destroy(); // only the headers of the one-byte probe are needed
          } catch (error) { if (!headOk) throw error; } // a good HEAD answer beats a failed probe
        }
        const chosen = probe && (isSuccess(probe.response) || !headOk) ? probe : head;
        const response = chosen.response;
        if (!isSuccess(response)) return json(res, 502, { error: `The source returned HTTP ${response.statusCode}.` });
        if (htmlResponse(response)) return json(res, 422, { error: 'This link returned a webpage, not a file. It may require a login or may have expired.' });
        const headLength = headOk ? head.response.headers['content-length'] : undefined;
        const rangeTotal = String(response.headers['content-range'] || '').match(/\/(\d+)$/)?.[1];
        const size = rangeTotal || (response.statusCode === 206 ? headLength : (response.headers['content-length'] || headLength)) || null;
        const range = [head.response, response].some(r => String(r.headers['accept-ranges'] || '').toLowerCase() === 'bytes' || Boolean(r.headers['content-range']));
        return json(res, 200, {
          filename: filenameFrom({ ...(headOk ? head.response.headers : {}), ...response.headers }, chosen.finalUrl),
          size,
          type: response.headers['content-type'] || 'Not provided by source',
          range,
          finalUrl: chosen.finalUrl.href,
        });
      } catch (error) { return json(res, 400, { error: error.message || 'Could not check this link.' }); }
    }

    if (url.pathname === '/api/download' && req.method === 'GET') {
      if (activeDownloads.size >= MAX_ACTIVE_DOWNLOADS) return fail(req, res, 429, 'LinkDrop is handling its maximum number of downloads. Try again shortly.');
      const target = url.searchParams.get('url');
      if (!target) return fail(req, res, 400, 'Missing file URL.');
      const id = crypto.randomUUID(); activeDownloads.add(id);
      let upstreamResponse; let clientGone = false;
      // Registered up front so a client that leaves while we are still connecting upstream is noticed.
      res.on('close', () => {
        clientGone = true;
        if (upstreamResponse && !res.writableEnded) upstreamResponse.destroy(new Error('Client disconnected.'));
      });
      try {
        const forward = {};
        if (req.headers.range) forward.range = req.headers.range;
        if (req.headers['if-range']) forward['if-range'] = req.headers['if-range'];
        forward['user-agent'] = req.headers['user-agent'] || 'LinkDrop/2.0';
        const result = await upstream(target, 'GET', forward);
        upstreamResponse = result.response;
        if (clientGone) { upstreamResponse.destroy(); return; }
        if (upstreamResponse.statusCode === 416) {
          // Let the browser's download manager see "range not satisfiable" instead of a generic 502.
          upstreamResponse.resume();
          const h = { 'cache-control': 'no-store' };
          if (upstreamResponse.headers['content-range']) h['content-range'] = upstreamResponse.headers['content-range'];
          res.writeHead(416, h); return res.end();
        }
        if (!isSuccess(upstreamResponse)) {
          upstreamResponse.resume();
          return fail(req, res, 502, `The source returned HTTP ${upstreamResponse.statusCode}.`);
        }
        if (htmlResponse(upstreamResponse)) {
          upstreamResponse.resume();
          return fail(req, res, 422, 'The source returned a webpage instead of a file. The link may have expired or require a login.');
        }
        const filename = filenameFrom(upstreamResponse.headers, result.finalUrl);
        const ascii = filename.replace(/[^\x20-\x7e]/g, '_').replace(/["\\]/g, '_');
        const encoded = encodeURIComponent(filename).replace(/['()*]/g, c => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);
        const headers = {
          'content-type': upstreamResponse.headers['content-type'] || 'application/octet-stream',
          'content-disposition': `attachment; filename="${ascii}"; filename*=UTF-8''${encoded}`,
          'cache-control': 'no-store',
          'x-content-type-options': 'nosniff',
          'referrer-policy': 'no-referrer',
        };
        for (const name of ['content-length', 'content-range', 'content-encoding', 'accept-ranges', 'last-modified', 'etag']) {
          if (upstreamResponse.headers[name]) headers[name] = upstreamResponse.headers[name];
        }
        res.writeHead(upstreamResponse.statusCode, headers);
        addIdleTimeout(upstreamResponse);
        await pipeline(upstreamResponse, res);
      } catch (error) {
        if (upstreamResponse && !upstreamResponse.destroyed) upstreamResponse.destroy();
        if (clientGone) return;
        if (!res.headersSent) fail(req, res, 502, error.message || 'Download failed.');
        else res.destroy(error);
      } finally { activeDownloads.delete(id); }
      return;
    }
    return json(res, 404, { error: 'Not found.' });
  }

  if (req.method !== 'GET' && req.method !== 'HEAD') return json(res, 405, { error: 'Method not allowed.' });
  const requested = url.pathname === '/' ? '/index.html' : url.pathname;
  const file = path.resolve(PUBLIC, `.${requested}`);
  if (file !== PUBLIC && !file.startsWith(PUBLIC + path.sep)) return json(res, 403, { error: 'Forbidden.' });
  try {
    const data = await readFile(file);
    const ext = path.extname(file);
    const types = { '.html': 'text/html; charset=utf-8', '.css': 'text/css; charset=utf-8', '.js': 'text/javascript; charset=utf-8', '.svg': 'image/svg+xml', '.woff2': 'font/woff2', '.png': 'image/png', '.ico': 'image/x-icon', '.webp': 'image/webp', '.json': 'application/json; charset=utf-8', '.txt': 'text/plain; charset=utf-8' };
    res.writeHead(200, { 'content-type': types[ext] || 'application/octet-stream', 'cache-control': ext === '.woff2' ? 'public, max-age=604800' : 'no-cache' });
    if (req.method === 'HEAD') return res.end();
    res.end(data);
  } catch { json(res, 404, { error: 'Not found.' }); }
}

const server = http.createServer((req, res) => {
  handle(req, res).catch(error => {
    console.error('Unhandled request error:', error);
    if (!res.headersSent) json(res, 500, { error: 'Something went wrong.' }); else res.destroy();
  });
});

server.requestTimeout = 30_000;
server.headersTimeout = 35_000;
server.keepAliveTimeout = 5_000;
server.listen(PORT, '0.0.0.0', () => console.log(`LinkDrop listening on ${PORT}`));

// Hosts send SIGTERM on redeploy: stop taking new work, give running transfers a short grace period.
function shutdown(signal) {
  console.log(`${signal} received, shutting down.`);
  server.close(() => process.exit(0));
  server.closeIdleConnections?.();
  setTimeout(() => process.exit(0), 20_000).unref();
}
process.on('SIGTERM', () => shutdown('SIGTERM'));
process.on('SIGINT', () => shutdown('SIGINT'));
