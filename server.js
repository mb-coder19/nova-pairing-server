/* NOVA pairing server — tiny, zero dependencies, Node >= 18.
 *
 * Flow: TV creates a session -> shows QR (phone URL + key in #fragment)
 * -> phone opens the page, types the source data, encrypts it in the
 * browser (ChaCha20-Poly1305, key never leaves the QR fragment) and
 * uploads only ciphertext -> TV polls, downloads once, decrypts.
 *
 * Privacy by design:
 * - The server never sees plaintext credentials or the encryption key.
 * - Sessions live in memory only, expire after 5 minutes, and are
 *   deleted the moment the TV picks the payload up (one-time).
 * - Request bodies, session ids and tokens are never logged.
 * - The TV token is stored only as a SHA-256 hash.
 *
 * Run:  node server.js            (PORT env, default 8787)
 * Put it behind HTTPS (any host / reverse proxy) before real use. */
'use strict';
const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = Number(process.env.PORT || 8787);
const SESSION_TTL_MS = 5 * 60 * 1000;
const MAX_BODY = 16 * 1024;
const TYPES = ['Stalker', 'Xtream', 'M3U', 'Direct link'];
const PUBLIC_DIR = path.join(__dirname, 'public');

/* id -> { type, tokenHash, expiresAt, payload|null } */
const sessions = new Map();

function sha256(s) {
  return crypto.createHash('sha256').update(s).digest();
}
function tokenOk(session, token) {
  if (!token || typeof token !== 'string') return false;
  const given = sha256(token);
  return given.length === session.tokenHash.length &&
    crypto.timingSafeEqual(given, session.tokenHash);
}
function sweep() {
  const now = Date.now();
  for (const [id, s] of sessions) if (s.expiresAt <= now) sessions.delete(id);
}
setInterval(sweep, 30 * 1000).unref();

/* Simple per-IP rate limit: 60 requests / minute. */
const hits = new Map();
function rateLimited(ip) {
  const now = Date.now();
  const entry = hits.get(ip) || { count: 0, reset: now + 60 * 1000 };
  if (now > entry.reset) { entry.count = 0; entry.reset = now + 60 * 1000; }
  entry.count++;
  hits.set(ip, entry);
  if (hits.size > 10000) hits.clear();
  return entry.count > 60;
}

function send(res, status, body, contentType) {
  const headers = {
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
    'Referrer-Policy': 'no-referrer',
    'X-Frame-Options': 'DENY',
    /* The TV app (widget origin) and the phone page both call the API. */
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Methods': 'GET, POST, DELETE, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, X-TV-Token',
  };
  if (body === undefined) { res.writeHead(status, headers); return res.end(); }
  headers['Content-Type'] = contentType || 'application/json; charset=utf-8';
  res.writeHead(status, headers);
  res.end(typeof body === 'string' ? body : JSON.stringify(body));
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > MAX_BODY) { reject(new Error('too large')); req.destroy(); return; }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')));
    req.on('error', reject);
  });
}

const STATIC = {
  '/phone.js': ['phone.js', 'text/javascript; charset=utf-8'],
  '/phone.css': ['phone.css', 'text/css; charset=utf-8'],
  '/crypto.js': ['crypto.js', 'text/javascript; charset=utf-8'],
};
const staticCache = {};
function serveStatic(res, name, type) {
  if (!staticCache[name]) {
    try { staticCache[name] = fs.readFileSync(path.join(PUBLIC_DIR, name), 'utf8'); }
    catch (e) { return send(res, 404, { error: 'not found' }); }
  }
  send(res, 200, staticCache[name], type);
}

async function handle(req, res) {
  const url = new URL(req.url, 'http://localhost');
  const pathname = url.pathname;
  const ip = req.socket.remoteAddress || 'unknown';
  if (rateLimited(ip)) return send(res, 429, { error: 'too many requests' });
  if (req.method === 'OPTIONS') return send(res, 204);

  if (pathname === '/healthz' && req.method === 'GET')
    return send(res, 200, { ok: true, service: 'nova-pairing' });

  if (STATIC[pathname] && req.method === 'GET')
    return serveStatic(res, STATIC[pathname][0], STATIC[pathname][1]);

  /* Phone page: /p/<session-id> (key + type ride in the #fragment). */
  if (/^\/p\/[A-Za-z0-9\-_]{16,64}$/.test(pathname) && req.method === 'GET')
    return serveStatic(res, 'phone.html', 'text/html; charset=utf-8');

  /* TV creates a session. */
  if (pathname === '/api/sessions' && req.method === 'POST') {
    let data;
    try { data = JSON.parse(await readBody(req) || '{}'); }
    catch (e) { return send(res, 400, { error: 'invalid json' }); }
    if (!TYPES.includes(data.type))
      return send(res, 400, { error: 'unknown type' });
    sweep();
    if (sessions.size > 5000) return send(res, 503, { error: 'busy' });
    const id = crypto.randomBytes(16).toString('base64url');
    const tvToken = crypto.randomBytes(32).toString('base64url');
    const expiresAt = Date.now() + SESSION_TTL_MS;
    sessions.set(id, {
      type: data.type, tokenHash: sha256(tvToken),
      expiresAt, payload: null,
    });
    return send(res, 201, { id, tvToken, expiresAt, ttlSeconds: SESSION_TTL_MS / 1000 });
  }

  const match = pathname.match(/^\/api\/sessions\/([A-Za-z0-9\-_]{16,64})(\/payload)?$/);
  if (match) {
    const id = match[1];
    const session = sessions.get(id);
    if (!session || session.expiresAt <= Date.now()) {
      sessions.delete(id);
      return send(res, 410, { error: 'expired' });
    }
    /* Phone uploads ciphertext (once). No token: possession of the QR
       link is the credential, and only the TV can decrypt anyway. */
    if (match[2] && req.method === 'POST') {
      if (session.payload) return send(res, 409, { error: 'already submitted' });
      let data;
      try { data = JSON.parse(await readBody(req) || '{}'); }
      catch (e) { return send(res, 400, { error: 'invalid json' }); }
      if (typeof data.ciphertext !== 'string' ||
          data.ciphertext.length < 40 || data.ciphertext.length > 8192 ||
          !/^[A-Za-z0-9\-_]+$/.test(data.ciphertext))
        return send(res, 400, { error: 'invalid payload' });
      session.payload = data.ciphertext;
      return send(res, 204);
    }
    /* TV polls / picks up (one-time: payload is deleted on delivery). */
    if (match[2] && req.method === 'GET') {
      if (!tokenOk(session, req.headers['x-tv-token']))
        return send(res, 403, { error: 'forbidden' });
      if (!session.payload) return send(res, 204);
      const ciphertext = session.payload;
      sessions.delete(id);
      return send(res, 200, { ciphertext });
    }
    /* TV cancels. */
    if (!match[2] && req.method === 'DELETE') {
      if (!tokenOk(session, req.headers['x-tv-token']))
        return send(res, 403, { error: 'forbidden' });
      sessions.delete(id);
      return send(res, 204);
    }
  }

  return send(res, 404, { error: 'not found' });
}

const server = http.createServer((req, res) => {
  handle(req, res).catch(() => {
    try { send(res, 500, { error: 'server error' }); } catch (e) { /* gone */ }
  });
});

if (require.main === module) {
  server.listen(PORT, () => {
    console.log('NOVA pairing server listening on port ' + PORT);
  });
}
module.exports = { server, sessions };
