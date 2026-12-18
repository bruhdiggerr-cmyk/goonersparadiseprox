import express from 'express';
import { createServer } from 'node:http';
import { createRequire } from 'node:module';
import { createHmac, timingSafeEqual } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { dirname, join } from 'node:path';

const require = createRequire(import.meta.url);
const { uvPath } = require('@titaniumnetwork-dev/ultraviolet');
const { epoxyPath } = require('@mercuryworkshop/epoxy-transport');
const { libcurlPath } = require('@mercuryworkshop/libcurl-transport');
const { baremuxPath } = require('@mercuryworkshop/bare-mux/node');
import { server as wisp, logging as wispLogging } from '@mercuryworkshop/wisp-js/server';

const pub = join(dirname(fileURLToPath(import.meta.url)), 'public');
const app = express();

// ---------------------------------------------------------------------------
// Configuration (override via environment variables)
// ---------------------------------------------------------------------------
const PORT = Number(process.env.PORT) || 8080;
const HOST = process.env.HOST || '0.0.0.0';
const ACCESS_TOKEN = (process.env.ACCESS_TOKEN || '').trim();
const AUTH_ENABLED = ACCESS_TOKEN.length > 0;
const COOKIE_NAME = 'un1x_session';

const MAX_WS_PER_IP = Math.max(1, Number(process.env.MAX_WS_PER_IP) || 4);
const MAX_WS_TOTAL = Math.max(1, Number(process.env.MAX_WS_TOTAL) || 50);
const MAX_WS_UPGRADES_PER_MIN = Math.max(1, Number(process.env.MAX_WS_UPGRADES_PER_MIN) || 30);
const MAX_LOGIN_ATTEMPTS_PER_MIN = 10;

const ALLOWED_ORIGINS = (process.env.ALLOWED_ORIGINS || '')
  .split(',')
  .map((s) => s.trim().toLowerCase())
  .filter(Boolean);

const EXTRA_BLOCKED_HOSTS = (process.env.BLOCKED_HOSTS || '')
  .split(',')
  .map((s) => s.trim())
  .filter(Boolean)
  .map((pattern) => new RegExp(`(^|\\.)${escapeRegExp(pattern)}$`, 'i'));

const DNS_SERVERS = (process.env.DNS_SERVERS || '1.1.1.3,1.0.0.3')
  .split(',')
  .map((s) => s.trim())
  .filter(Boolean);

const WISP_STREAM_LIMIT_PER_HOST = Math.max(1, Number(process.env.WISP_STREAM_LIMIT_PER_HOST) || 10);
const WISP_STREAM_LIMIT_TOTAL = Math.max(1, Number(process.env.WISP_STREAM_LIMIT_TOTAL) || 32);

// ---------------------------------------------------------------------------
// Wisp server hardening (no open relay, no private/loopback/IP bypass)
// ---------------------------------------------------------------------------
if (wispLogging && typeof wispLogging.set_level === 'function') {
  wispLogging.set_level(process.env.NODE_ENV === 'production' ? wispLogging.WARN : wispLogging.INFO);
}

wisp.options.allow_direct_ip = false;
wisp.options.allow_private_ips = false;
wisp.options.allow_loopback_ips = false;
wisp.options.allow_udp_streams = false;
wisp.options.allow_tcp_streams = true;
wisp.options.port_whitelist = [80, 443];
wisp.options.hostname_blacklist = [
  /^localhost$/i,
  /\.local$/i,
  /\.internal$/i,
  /metadata\.google\.internal$/i,
  ...EXTRA_BLOCKED_HOSTS,
];
wisp.options.dns_method = 'resolve';
if (DNS_SERVERS.length > 0) {
  wisp.options.dns_servers = DNS_SERVERS;
}
wisp.options.dns_result_order = 'ipv4first';
wisp.options.stream_limit_per_host = WISP_STREAM_LIMIT_PER_HOST;
wisp.options.stream_limit_total = WISP_STREAM_LIMIT_TOTAL;
wisp.options.send_buffer_size = 64;
wisp.options.parse_real_ip = true;

// ---------------------------------------------------------------------------
// Helpers: auth, cookies, origin validation, rate limiting
// ---------------------------------------------------------------------------
function escapeRegExp(str) {
  return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function sessionSignature(token) {
  return createHmac('sha256', token).update('un1x-session-v1').digest('hex');
}

function safeEqual(a, b) {
  const bufA = Buffer.from(String(a || ''));
  const bufB = Buffer.from(String(b || ''));
  if (bufA.length !== bufB.length) return false;
  return timingSafeEqual(bufA, bufB);
}

function parseCookies(header) {
  const out = {};
  if (!header) return out;
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const key = part.slice(0, idx).trim();
    const val = part.slice(idx + 1).trim();
    try {
      out[key] = decodeURIComponent(val);
    } catch {
      out[key] = val;
    }
  }
  return out;
}

function isAuthenticated(req) {
  if (!AUTH_ENABLED) return true;
  const cookies = parseCookies(req.headers.cookie);
  const expected = sessionSignature(ACCESS_TOKEN);
  if (cookies[COOKIE_NAME] && safeEqual(cookies[COOKIE_NAME], expected)) {
    return true;
  }
  const authHeader = req.headers.authorization || '';
  if (authHeader.startsWith('Bearer ') && safeEqual(authHeader.slice(7).trim(), ACCESS_TOKEN)) {
    return true;
  }
  return false;
}

function getClientIp(req) {
  const xff = req.headers['x-forwarded-for'];
  if (typeof xff === 'string' && xff.length > 0) {
    return xff.split(',')[0].trim();
  }
  return req.socket?.remoteAddress || 'unknown';
}

function isAllowedOrigin(req) {
  const origin = req.headers.origin;
  if (!origin) return true;
  let parsed;
  try {
    parsed = new URL(origin);
  } catch {
    return false;
  }
  if (ALLOWED_ORIGINS.length > 0) {
    return ALLOWED_ORIGINS.includes(parsed.origin.toLowerCase());
  }
  const host = (req.headers.host || '').toLowerCase();
  return parsed.host.toLowerCase() === host;
}

function createWindowLimiter(maxPerMin) {
  const hits = new Map();
  setInterval(() => {
    const cutoff = Date.now() - 60_000;
    for (const [ip, times] of hits.entries()) {
      const recent = times.filter((t) => t > cutoff);
      if (recent.length === 0) hits.delete(ip);
      else hits.set(ip, recent);
    }
  }, 60_000).unref();

  return (ip) => {
    const now = Date.now();
    const cutoff = now - 60_000;
    const recent = (hits.get(ip) || []).filter((t) => t > cutoff);
    if (recent.length >= maxPerMin) {
      hits.set(ip, recent);
      return false;
    }
    recent.push(now);
    hits.set(ip, recent);
    return true;
  };
}

const allowUpgrade = createWindowLimiter(MAX_WS_UPGRADES_PER_MIN);
const allowLogin = createWindowLimiter(MAX_LOGIN_ATTEMPTS_PER_MIN);

const activeWsByIp = new Map();
let activeWsTotal = 0;

function loginPageHtml(errorMessage = '') {
  const errBlock = errorMessage
    ? `<p class="err">${errorMessage}</p>`
    : '';
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Un1x — Sign in</title>
<style>
  :root { --bg:#0f0f12; --panel:#17171c; --border:#2a2a30; --text:#ececef; --muted:#8a8a94; --accent:#fafafa; --err:#f28b82; }
  * { box-sizing:border-box; margin:0; padding:0; }
  body { min-height:100vh; display:grid; place-items:center; background:var(--bg); color:var(--text); font:15px ui-sans-serif, system-ui, -apple-system, "Segoe UI", sans-serif; padding:20px; }
  form { width:100%; max-width:360px; background:var(--panel); border:1px solid var(--border); border-radius:16px; padding:28px; }
  h1 { font-size:22px; font-weight:700; letter-spacing:-.03em; margin-bottom:6px; }
  p.sub { font-size:13px; color:var(--muted); margin-bottom:20px; line-height:1.45; }
  label { display:block; font-size:13px; color:var(--muted); margin-bottom:6px; }
  input { width:100%; background:#101014; border:1px solid var(--border); border-radius:10px; padding:11px 12px; color:var(--text); font:14px inherit; outline:0; }
  input:focus { border-color:#5a5a64; }
  button { width:100%; margin-top:14px; background:var(--accent); color:#111; border:0; border-radius:10px; padding:11px 14px; font:600 14px inherit; cursor:pointer; }
  button:hover { opacity:.92; }
  .err { margin-top:12px; font-size:13px; color:var(--err); }
</style>
</head>
<body>
  <form method="POST" action="/auth/login">
    <h1>Un1x</h1>
    <p class="sub">This is a private instance. Enter the access token to continue.</p>
    <label for="token">Access token</label>
    <input id="token" name="token" type="password" autocomplete="current-password" required autofocus>
    <button type="submit">Sign in</button>
    ${errBlock}
  </form>
</body>
</html>`;
}

// ---------------------------------------------------------------------------
// Express middleware & routes
// ---------------------------------------------------------------------------
app.disable('x-powered-by');
app.set('trust proxy', 1);

app.use((_req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'SAMEORIGIN');
  res.setHeader('Referrer-Policy', 'no-referrer');
  next();
});

// Unauthenticated health check for hosting platforms
app.get('/healthz', (_req, res) => {
  res.status(200).json({ status: 'ok' });
});

// Auth status endpoint (safe metadata only)
app.get('/auth/status', (req, res) => {
  res.json({ authEnabled: AUTH_ENABLED, authenticated: isAuthenticated(req) });
});

app.get('/login', (req, res) => {
  if (!AUTH_ENABLED || isAuthenticated(req)) {
    return res.redirect('/');
  }
  return res.status(200).type('html').send(loginPageHtml());
});

app.post('/auth/login', express.urlencoded({ extended: false }), (req, res) => {
  if (!AUTH_ENABLED) return res.redirect('/');
  const ip = getClientIp(req);
  if (!allowLogin(ip)) {
    return res.status(429).type('html').send(loginPageHtml('Too many attempts. Please wait a minute.'));
  }
  const submitted = String(req.body?.token || '').trim();
  if (!safeEqual(submitted, ACCESS_TOKEN)) {
    return res.status(401).type('html').send(loginPageHtml('Invalid access token.'));
  }
  const isSecure = req.secure || req.headers['x-forwarded-proto'] === 'https';
  res.setHeader(
    'Set-Cookie',
    `${COOKIE_NAME}=${encodeURIComponent(sessionSignature(ACCESS_TOKEN))}; HttpOnly; SameSite=Strict; Path=/; Max-Age=604800${isSecure ? '; Secure' : ''}`
  );
  return res.redirect('/');
});

app.post('/auth/logout', (_req, res) => {
  res.setHeader('Set-Cookie', `${COOKIE_NAME}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0`);
  return res.redirect('/login');
});

// Gate all application & proxy transport assets when ACCESS_TOKEN is set
app.use((req, res, next) => {
  if (!AUTH_ENABLED || isAuthenticated(req)) return next();
  if (req.path === '/robots.txt') return next();
  if (req.accepts('html') && !req.path.includes('.')) {
    return res.redirect('/login');
  }
  return res.status(401).json({ error: 'Authentication required' });
});

app.use(express.static(pub));                 // UI, sw.js, uv/uv.config.js, robots.txt
app.use('/uv/', express.static(uvPath));      // Ultraviolet bundle, handler, client, sw
app.use('/epoxy/', express.static(epoxyPath));
app.use('/libcurl/', express.static(libcurlPath));
app.use('/baremux/', express.static(baremuxPath));

// ---------------------------------------------------------------------------
// HTTP / WebSocket upgrade server with auth, origin & rate guards
// ---------------------------------------------------------------------------
const server = createServer(app);

function rejectUpgrade(socket, statusLine) {
  try {
    socket.write(`HTTP/1.1 ${statusLine}\r\nConnection: close\r\n\r\n`);
  } catch {}
  socket.destroy();
}

server.on('upgrade', (req, socket, head) => {
  if (!req.url || !req.url.startsWith('/wisp')) {
    return rejectUpgrade(socket, '404 Not Found');
  }

  if (!isAllowedOrigin(req)) {
    return rejectUpgrade(socket, '403 Forbidden');
  }

  if (!isAuthenticated(req)) {
    return rejectUpgrade(socket, '401 Unauthorized');
  }

  const ip = getClientIp(req);
  if (!allowUpgrade(ip)) {
    return rejectUpgrade(socket, '429 Too Many Requests');
  }

  const perIpCount = activeWsByIp.get(ip) || 0;
  if (perIpCount >= MAX_WS_PER_IP || activeWsTotal >= MAX_WS_TOTAL) {
    return rejectUpgrade(socket, '429 Too Many Requests');
  }

  activeWsByIp.set(ip, perIpCount + 1);
  activeWsTotal += 1;

  let cleaned = false;
  const cleanup = () => {
    if (cleaned) return;
    cleaned = true;
    activeWsTotal = Math.max(0, activeWsTotal - 1);
    const next = (activeWsByIp.get(ip) || 1) - 1;
    if (next <= 0) activeWsByIp.delete(ip);
    else activeWsByIp.set(ip, next);
  };

  socket.once('close', cleanup);
  socket.once('error', cleanup);

  wisp.routeRequest(req, socket, head);
});

server.listen(PORT, HOST, () => {
  const mode = AUTH_ENABLED ? 'protected (ACCESS_TOKEN enabled)' : 'unauthenticated (set ACCESS_TOKEN for non-local use)';
  console.log(`Un1x running on http://${HOST === '0.0.0.0' ? 'localhost' : HOST}:${PORT} [${mode}]`);
});

function shutdown() {
  server.close(() => process.exit(0));
  setTimeout(() => process.exit(0), 5000).unref();
}

process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
