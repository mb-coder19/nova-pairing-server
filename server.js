/* NOVA pairing server — tiny, zero dependencies, Node >= 18.
 *
 * Flow: TV creates a session -> shows QR (phone URL + key in #fragment)
 * -> phone opens the page, types the source data, encrypts it in the
 * browser (ChaCha20-Poly1305, key never leaves the QR fragment) and
 * uploads only ciphertext -> TV polls, downloads once, decrypts.
 *
 * Privacy by design:
 * - The QR flow never shows the server plaintext credentials or the key.
 * - Login fallback (/api/proxy, since v4.8): if the TV cannot log in
 *   directly (CORS, TV-browser identity rejected, MAC cookie cannot be
 *   set), the TV may ask this server to make that one provider API
 *   request with a player identity. Credentials then transit this
 *   server over HTTPS in the request body; they are never stored or
 *   logged, only IPTV API paths are allowed, and private/reserved
 *   target addresses are refused (SSRF guard).
 * - Cover proxy (/api/image, proxy-first since v5.6): covers are
 *   fetched here first with player identity + same-site Referer and
 *   cached (images only, size-capped, SSRF-guarded, never logged).
 * - Sessions live in memory only, expire after 5 minutes, and are
 *   deleted the moment the TV picks the payload up (one-time).
 * - Request bodies, session ids and tokens are never logged.
 * - The TV token is stored only as a SHA-256 hash.
 *
 * Run:  node server.js            (PORT env, default 8787)
 * Put it behind HTTPS (any host / reverse proxy) before real use. */
'use strict';
const http = require('http');
const https = require('https');
const dns = require('dns');
const net = require('net');
const zlib = require('zlib');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = Number(process.env.PORT || 8787);
const SESSION_TTL_MS = 5 * 60 * 1000;
const MAX_BODY = 16 * 1024;
const TYPES = ['Stalker', 'Xtream', 'M3U', 'Direct link', 'TMDB'];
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

function readBody(req, maxBody) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > (maxBody || MAX_BODY)) { reject(new Error('too large')); req.destroy(); return; }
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


/* ---------- login fallback proxy (v4.8) ---------- */
const PROXY_UAS = {
  tivimate: 'TiviMate/4.7.0 (Linux; Android 11)',
  smarters: 'IPTVSmartersPlayer',
  vlc: 'VLC/3.0.20 LibVLC/3.0.20',
  mag: 'Mozilla/5.0 (QtEmbedded; U; Linux; C) AppleWebKit/533.3 ' +
    '(KHTML, like Gecko) MAG200 stbapp ver: 2 rev: 250 Safari/533.3',
};
const PROXY_PATH_OK =
  /\/(player_api\.php|portal\.php|load\.php|get\.php|xmltv\.php)$/i;
const PROXY_MAX_RESPONSE = 64 * 1024 * 1024;
const proxyHits = new Map();
function proxyRateLimited(ip) {
  const now = Date.now();
  const entry = proxyHits.get(ip) || { count: 0, reset: now + 60 * 1000 };
  if (now > entry.reset) { entry.count = 0; entry.reset = now + 60 * 1000; }
  entry.count++;
  proxyHits.set(ip, entry);
  if (proxyHits.size > 10000) proxyHits.clear();
  return entry.count > 900; /* v5.2: parallel catalogue paging */
}
function ipBlocked(ip) {
  if (process.env.NOVA_PROXY_ALLOW_PRIVATE === '1') return false;
  if (net.isIPv4(ip)) {
    const [a, b] = ip.split('.').map(Number);
    return a === 0 || a === 10 || a === 127 || a >= 224 ||
      (a === 100 && b >= 64 && b <= 127) ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && (b === 0 || b === 168)) ||
      (a === 198 && (b === 18 || b === 51)) ||
      (a === 203 && b === 0);
  }
  if (net.isIPv6(ip)) {
    const v = ip.toLowerCase();
    return v === '::' || v === '::1' || v.startsWith('fe8') ||
      v.startsWith('fe9') || v.startsWith('fea') || v.startsWith('feb') ||
      v.startsWith('fc') || v.startsWith('fd') || v.startsWith('ff') ||
      v.startsWith('::ffff:127.') || v.startsWith('::ffff:10.') ||
      v.startsWith('::ffff:192.168.');
  }
  return true;
}
function resolveChecked(hostname) {
  return new Promise((resolve, reject) => {
    if (net.isIP(hostname)) {
      if (ipBlocked(hostname)) return reject(new Error('blocked address'));
      return resolve(hostname);
    }
    dns.lookup(hostname, { all: true }, (err, addresses) => {
      if (err || !addresses || !addresses.length)
        return reject(new Error('dns'));
      if (addresses.some((a) => ipBlocked(a.address)))
        return reject(new Error('blocked address'));
      resolve(addresses[0].address);
    });
  });
}
async function proxyFetch(urlString, ua, headers, redirectsLeft) {
  const url = new URL(urlString);
  if (url.protocol !== 'http:' && url.protocol !== 'https:')
    throw new Error('bad protocol');
  if (url.username || url.password) throw new Error('userinfo not allowed');
  const isPlaylist = /\.(m3u8?|txt)$/i.test(url.pathname) ||
    /playlist/i.test(url.pathname);
  if (!PROXY_PATH_OK.test(url.pathname) && !isPlaylist)
    throw new Error('path not allowed');
  await resolveChecked(url.hostname);
  const outHeaders = {
    'User-Agent': PROXY_UAS[ua] || 'NOVA/4.8 (Samsung TV)',
    'Accept': 'application/json, text/plain, */*',
    'Accept-Encoding': 'gzip, deflate',
  };
  for (const name of ['cookie', 'authorization', 'x-user-agent', 'referer']) {
    const value = headers && headers[name];
    if (typeof value === 'string' && value.length <= 2048 &&
        !/[\r\n]/.test(value))
      outHeaders[name] = value;
  }
  if (ua === 'mag' && !outHeaders['x-user-agent'])
    outHeaders['x-user-agent'] = 'Model: MAG250; Link: WiFi';
  const lib = url.protocol === 'https:' ? https : http;
  const result = await new Promise((resolve, reject) => {
    const req = lib.request(url, {
      method: 'GET', headers: outHeaders, timeout: 30000,
      rejectUnauthorized: false, /* panels often use self-signed certs */
    }, (res) => {
      const chunks = [];
      let size = 0;
      let stream = res;
      const enc = String(res.headers['content-encoding'] || '').toLowerCase();
      if (enc === 'gzip') stream = res.pipe(zlib.createGunzip());
      else if (enc === 'deflate') stream = res.pipe(zlib.createInflate());
      stream.on('data', (chunk) => {
        size += chunk.length;
        if (size > PROXY_MAX_RESPONSE) {
          req.destroy();
          reject(new Error('response too large'));
          return;
        }
        chunks.push(chunk);
      });
      stream.on('end', () => resolve({
        status: res.statusCode,
        location: res.headers.location || '',
        body: Buffer.concat(chunks).toString('utf8'),
      }));
      stream.on('error', reject);
    });
    req.on('timeout', () => { req.destroy(); reject(new Error('timeout')); });
    req.on('error', reject);
    req.end();
  });
  if ([301, 302, 303, 307, 308].includes(result.status) &&
      result.location && redirectsLeft > 0) {
    const next = new URL(result.location, url).toString();
    return proxyFetch(next, ua, headers, redirectsLeft - 1);
  }
  return result;
}
async function handleProxy(req, res, ip) {
  if (proxyRateLimited(ip))
    return send(res, 429, { error: 'too many proxy requests' });
  let data;
  try { data = JSON.parse(await readBody(req, 64 * 1024) || '{}'); }
  catch (e) { return send(res, 400, { error: 'invalid json' }); }
  if (typeof data.url !== 'string' || data.url.length > 8192)
    return send(res, 400, { error: 'invalid url' });
  try {
    const result = await proxyFetch(data.url, data.ua, data.headers || {}, 3);
    return send(res, 200, { status: result.status, body: result.body });
  } catch (e) {
    const msg = String((e && e.message) || '');
    if (/path not allowed|bad protocol|userinfo|blocked address/.test(msg))
      return send(res, 400, { error: msg });
    return send(res, 502, { error: 'provider not reachable via proxy' });
  }
}

/* ---------- cover image proxy (v5.6: proxy FIRST) ----------
   Hussam's TV test: 99% of covers missing because the provider
   refuses the TV browser identity. The TV now asks here first for
   every cover. We fetch with a player User-Agent AND a same-site
   Referer (hotlink protection), retry with MAG/browser identities
   on 401/403/406/429, decode gzip, sniff the real image type from
   magic bytes (panels often serve covers as octet-stream/html),
   and cache in memory (LRU, ~64MB) so repeat covers are instant.
   Images only, size-capped, SSRF-guarded, never logged. */
const imageHits = new Map();
function imageRateLimited(ip) {
  const now = Date.now();
  const entry = imageHits.get(ip) || { count: 0, reset: now + 60 * 1000 };
  if (now > entry.reset) { entry.count = 0; entry.reset = now + 60 * 1000; }
  entry.count++;
  imageHits.set(ip, entry);
  if (imageHits.size > 10000) imageHits.clear();
  return entry.count > 2000; /* proxy-first: a grid is 60 covers */
}
const imageCache = new Map(); /* url -> {type, body, at} */
let imageCacheBytes = 0;
function imageCacheGet(url) {
  const hit = imageCache.get(url);
  if (!hit) return null;
  if (Date.now() - hit.at > 24 * 60 * 60 * 1000) {
    imageCacheBytes -= hit.body.length;
    imageCache.delete(url);
    return null;
  }
  imageCache.delete(url); imageCache.set(url, hit); /* LRU touch */
  return hit;
}
function imageCachePut(url, type, body) {
  if (body.length > 4 * 1024 * 1024) return;
  const old = imageCache.get(url);
  if (old) imageCacheBytes -= old.body.length;
  imageCache.set(url, { type, body, at: Date.now() });
  imageCacheBytes += body.length;
  while (imageCacheBytes > 64 * 1024 * 1024 && imageCache.size) {
    const firstKey = imageCache.keys().next().value;
    imageCacheBytes -= imageCache.get(firstKey).body.length;
    imageCache.delete(firstKey);
  }
}
function sniffImageType(body, declared) {
  if (body.length > 12) {
    if (body[0] === 0xff && body[1] === 0xd8) return 'image/jpeg';
    if (body[0] === 0x89 && body[1] === 0x50) return 'image/png';
    if (body.toString('ascii', 0, 4) === 'GIF8') return 'image/gif';
    if (body.toString('ascii', 0, 4) === 'RIFF' &&
        body.toString('ascii', 8, 12) === 'WEBP') return 'image/webp';
    if (body.toString('ascii', 4, 8) === 'ftyp' &&
        /avif|avis/.test(body.toString('ascii', 8, 12))) return 'image/avif';
    if (body[0] === 0x42 && body[1] === 0x4d) return 'image/bmp';
    const head = body.toString('utf8', 0, Math.min(256, body.length));
    if (/<svg[\s>]/i.test(head)) return 'image/svg+xml';
  }
  return /^image\//i.test(declared || '') ? declared : '';
}
const IMAGE_UAS = [
  () => PROXY_UAS.tivimate,
  () => PROXY_UAS.mag,
  () => 'Mozilla/5.0 (SMART-TV; Linux; Tizen 6.0) AppleWebKit/537.36 ' +
    '(KHTML, like Gecko) SamsungBrowser/4.0 TV Safari/537.36',
];
async function imageFetchOnce(url, ua, refererMode, jpegOnly) {
  await resolveChecked(url.hostname);
  const lib = url.protocol === 'https:' ? https : http;
  const headers = {
    'User-Agent': ua,
    /* No AVIF first: Samsung TVs may not decode it (v6.6). */
    'Accept': jpegOnly
      ? 'image/jpeg,image/png,image/*;q=0.5'
      : 'image/jpeg,image/png,image/webp,image/gif,image/*;q=0.5',
    'Accept-Encoding': 'gzip, deflate',
  };
  if (refererMode !== 'none')
    headers.Referer = url.protocol + '//' + url.host + '/';
  return new Promise((resolve, reject) => {
    const req = lib.request(url, {
      method: 'GET', timeout: 8000, rejectUnauthorized: false,
      headers,
    }, (res) => {
      const chunks = []; let size = 0;
      let stream = res;
      const enc = String(res.headers['content-encoding'] || '').toLowerCase();
      if (enc === 'gzip') stream = res.pipe(zlib.createGunzip());
      else if (enc === 'deflate') stream = res.pipe(zlib.createInflate());
      stream.on('data', (chunk) => {
        size += chunk.length;
        if (size > 8 * 1024 * 1024) { req.destroy(); reject(new Error('too large')); return; }
        chunks.push(chunk);
      });
      stream.on('end', () => resolve({
        status: res.statusCode,
        location: res.headers.location || '',
        type: String(res.headers['content-type'] || '').split(';')[0].trim(),
        body: Buffer.concat(chunks),
      }));
      stream.on('error', reject);
    });
    req.on('timeout', () => { req.destroy(); reject(new Error('timeout')); });
    req.on('error', reject);
    req.end();
  });
}
async function imageFetchAttempt(urlString, redirectsLeft, combo, jpegOnly) {
  const url = new URL(urlString);
  if (url.protocol !== 'http:' && url.protocol !== 'https:')
    throw new Error('bad protocol');
  if (url.username || url.password) throw new Error('userinfo not allowed');
  if (/\.(mp4|mkv|ts|avi|mov|m3u8|mpd)$/i.test(url.pathname))
    throw new Error('not an image');
  const result = await imageFetchOnce(url,
    IMAGE_UAS[Math.min(combo.ua, IMAGE_UAS.length - 1)](),
    combo.referer, jpegOnly);
  if ([301, 302, 303, 307, 308].includes(result.status) &&
      result.location && redirectsLeft > 0)
    return imageFetchAttempt(new URL(result.location, url).toString(),
      redirectsLeft - 1, combo, jpegOnly);
  return result;
}
const IMAGE_COMBOS = [
  { ua: 0, referer: 'site' },
  { ua: 1, referer: 'site' },
  { ua: 2, referer: 'site' },
  { ua: 0, referer: 'none' },
  { ua: 2, referer: 'none' },
];
async function imageFetch(urlString, jpegOnly) {
  let lastResult = null, lastError = null;
  for (const combo of IMAGE_COMBOS) {
    try {
      const result = await imageFetchAttempt(urlString, 4, combo, jpegOnly);
      if (result.status >= 200 && result.status < 300 &&
          result.body.length)
        return result;
      lastResult = result;
      /* Only identity/referer refusals are worth another combo. */
      if (![400, 401, 403, 404, 406, 429, 451, 500, 502, 503]
          .includes(result.status))
        return result;
    } catch (e) {
      lastError = e;
      if (/bad protocol|userinfo|blocked address|not an image/
          .test(String(e && e.message)))
        throw e;
      break; /* network error: try alternate scheme below */
    }
  }
  if (lastError) {
    /* http<->https retry: many cover hosts answer on one scheme only. */
    try {
      const alt = new URL(urlString);
      alt.protocol = alt.protocol === 'https:' ? 'http:' : 'https:';
      const result = await imageFetchAttempt(alt.toString(), 4,
        IMAGE_COMBOS[0], jpegOnly);
      if (result.status >= 200 && result.status < 300 && result.body.length)
        return result;
      lastResult = result;
    } catch (e) { /* keep original error */ }
    if (!lastResult) throw lastError;
  }
  return lastResult;
}
/* v6.6: identical cover URLs coalesce into one fetch, at most 6
   fetches run at once, hard failures are negative-cached briefly so
   a dead cover host cannot stampede the free-tier server. */
const imageInflight = new Map();
const imageNegative = new Map();
let imageActive = 0;
const imageWaiters = [];
function imageSemaphore(fn) {
  return new Promise((resolve, reject) => {
    const run = () => {
      imageActive++;
      fn().then(resolve, reject).finally(() => {
        imageActive--;
        const next = imageWaiters.shift();
        if (next) next();
      });
    };
    if (imageActive < 6) run();
    else imageWaiters.push(run);
  });
}
function fetchImageCoalesced(target) {
  if (imageInflight.has(target)) return imageInflight.get(target);
  const job = imageSemaphore(async () => {
    let result = await imageFetch(target, false);
    let type = result ? sniffImageType(result.body, result.type) : '';
    if (type === 'image/avif') {
      /* TV may not decode AVIF: ask again for JPEG/PNG only. */
      const retry = await imageFetch(target, true).catch(() => null);
      const retryType = retry
        ? sniffImageType(retry.body, retry.type) : '';
      if (retry && retryType && retryType !== 'image/avif') {
        result = retry; type = retryType;
      } else {
        return { ok: false };
      }
    }
    if (!result || result.status < 200 || result.status >= 300 ||
        !type || !result.body.length)
      return { ok: false };
    imageCachePut(target, type, result.body);
    return { ok: true, type, body: result.body };
  }).finally(() => { imageInflight.delete(target); });
  imageInflight.set(target, job);
  return job;
}
async function handleImage(req, res, ip, url) {
  if (imageRateLimited(ip))
    return send(res, 429, { error: 'too many image requests' });
  const target = url.searchParams.get('url') || '';
  if (!target || target.length > 8192)
    return send(res, 400, { error: 'invalid url' });
  const cached = imageCacheGet(target);
  if (cached) {
    res.writeHead(200, {
      'Content-Type': cached.type,
      'Cache-Control': 'public, max-age=604800, immutable',
      'Access-Control-Allow-Origin': '*',
      'X-Content-Type-Options': 'nosniff',
      'Referrer-Policy': 'no-referrer',
      'X-Nova-Cache': 'hit',
    });
    return res.end(cached.body);
  }
  const failedAt = imageNegative.get(target);
  if (failedAt && Date.now() - failedAt < 60 * 1000)
    return send(res, 502, { error: 'image not reachable' });
  if (failedAt) imageNegative.delete(target);
  try {
    const result = await fetchImageCoalesced(target);
    if (!result.ok) {
      if (imageNegative.size > 2000) imageNegative.clear();
      imageNegative.set(target, Date.now());
      return send(res, 502, { error: 'image not reachable' });
    }
    res.writeHead(200, {
      'Content-Type': result.type,
      'Cache-Control': 'public, max-age=604800, immutable',
      'Access-Control-Allow-Origin': '*',
      'X-Content-Type-Options': 'nosniff',
      'Referrer-Policy': 'no-referrer',
    });
    return res.end(result.body);
  } catch (e) {
    const msg = String((e && e.message) || '');
    if (/bad protocol|userinfo|blocked address|not an image/.test(msg))
      return send(res, 400, { error: msg });
    if (imageNegative.size > 2000) imageNegative.clear();
    imageNegative.set(target, Date.now());
    return send(res, 502, { error: 'image not reachable' });
  }
}

/* ---------- stream fallback proxy (v5.4) ----------
   Last-resort playback route: if the provider refuses the TV
   identity, AVPlay retries the stream through here with a player
   identity. Pipes bytes (Range forwarded for VOD seek), follows
   redirects, rewrites HLS playlists so segments also come through
   here. SSRF-guarded like the other proxies, never logged.
   Honest limit: a free-tier host has limited bandwidth, so this
   can buffer — it is a fallback, direct stays first. */
const streamHits = new Map();
function streamRateLimited(ip) {
  const now = Date.now();
  const entry = streamHits.get(ip) || { count: 0, reset: now + 60 * 1000 };
  if (now > entry.reset) { entry.count = 0; entry.reset = now + 60 * 1000; }
  entry.count++;
  streamHits.set(ip, entry);
  if (streamHits.size > 10000) streamHits.clear();
  return entry.count > 240; /* HLS segments count individually */
}
function streamFetch(urlString, range, redirectsLeft, ua) {
  return new Promise(async (resolve, reject) => {
    let url;
    try { url = new URL(urlString); } catch (e) { return reject(new Error('invalid url')); }
    if (url.protocol !== 'http:' && url.protocol !== 'https:')
      return reject(new Error('bad protocol'));
    if (url.username || url.password) return reject(new Error('userinfo not allowed'));
    try { await resolveChecked(url.hostname); }
    catch (e) { return reject(e); }
    const headers = {
      'User-Agent': PROXY_UAS[ua] || PROXY_UAS.tivimate,
      'Accept': '*/*',
      'Accept-Encoding': 'identity',
    };
    if (ua === 'mag') headers['X-User-Agent'] = 'Model: MAG250; Link: WiFi';
    if (range && /^bytes=\d*-\d*$/.test(range)) headers.Range = range;
    const lib = url.protocol === 'https:' ? https : http;
    const req = lib.request(url, {
      method: 'GET', headers, timeout: 30000, rejectUnauthorized: false,
    }, (res) => {
      const status = res.statusCode;
      if ([301, 302, 303, 307, 308].includes(status) &&
          res.headers.location && redirectsLeft > 0) {
        res.resume();
        const next = new URL(res.headers.location, url).toString();
        return resolve(streamFetch(next, range, redirectsLeft - 1, ua));
      }
      resolve({ status, headers: res.headers, stream: res, finalUrl: url.toString() });
    });
    req.on('timeout', () => { req.destroy(); reject(new Error('timeout')); });
    req.on('error', reject);
    req.end();
  });
}
function rewriteHls(text, baseUrl, selfBase) {
  const prox = (u) => selfBase + '/api/stream?url=' +
    encodeURIComponent(new URL(u, baseUrl).toString());
  return text.split(/\r?\n/).map((line) => {
    const t = line.trim();
    if (!t) return line;
    if (t[0] === '#')
      return line.replace(/URI="([^"]+)"/g, (m, u) => 'URI="' + prox(u) + '"');
    return prox(t);
  }).join('\n');
}
async function handleStream(req, res, ip, url) {
  if (streamRateLimited(ip))
    return send(res, 429, { error: 'too many stream requests' });
  const target = url.searchParams.get('url') || '';
  if (!target || target.length > 8192)
    return send(res, 400, { error: 'invalid url' });
  const ua = url.searchParams.get('ua') || 'tivimate';
  let result;
  try {
    result = await streamFetch(target, req.headers.range || '', 4, ua);
  } catch (e) {
    const msg = String((e && e.message) || '');
    if (/bad protocol|userinfo|blocked address|invalid url/.test(msg))
      return send(res, 400, { error: msg });
    return send(res, 502, { error: 'stream not reachable via proxy' });
  }
  const type = String(result.headers['content-type'] || '');
  const isHls = /mpegurl/i.test(type) || /\.m3u8($|\?)/i.test(result.finalUrl);
  if (isHls && result.status >= 200 && result.status < 300) {
    const chunks = []; let size = 0;
    result.stream.on('data', (c) => {
      size += c.length;
      if (size > 2 * 1024 * 1024) { result.stream.destroy(); }
      else chunks.push(c);
    });
    result.stream.on('end', () => {
      const proto = req.headers['x-forwarded-proto'] || 'https';
      const selfBase = proto + '://' + req.headers.host;
      const body = rewriteHls(Buffer.concat(chunks).toString('utf8'),
        result.finalUrl, selfBase);
      res.writeHead(200, {
        'Content-Type': 'application/vnd.apple.mpegurl',
        'Cache-Control': 'no-store',
        'Access-Control-Allow-Origin': '*',
      });
      res.end(body);
    });
    result.stream.on('error', () => {
      try { send(res, 502, { error: 'stream interrupted' }); } catch (e) {}
    });
    return;
  }
  const out = {
    'Content-Type': type || 'application/octet-stream',
    'Cache-Control': 'no-store',
    'Access-Control-Allow-Origin': '*',
    'Accept-Ranges': result.headers['accept-ranges'] || 'bytes',
  };
  if (result.headers['content-length'])
    out['Content-Length'] = result.headers['content-length'];
  if (result.headers['content-range'])
    out['Content-Range'] = result.headers['content-range'];
  res.writeHead(result.status, out);
  result.stream.pipe(res);
  req.on('close', () => { try { result.stream.destroy(); } catch (e) {} });
}

async function handle(req, res) {
  const url = new URL(req.url, 'http://localhost');
  const pathname = url.pathname;
  const ip = req.socket.remoteAddress || 'unknown';
  if (pathname !== '/api/image' && pathname !== '/api/proxy' && pathname !== '/api/stream' && rateLimited(ip))
    return send(res, 429, { error: 'too many requests' });
  if (req.method === 'OPTIONS') return send(res, 204);

  if (pathname === '/api/proxy' && req.method === 'POST')
    return handleProxy(req, res, ip);

  if (pathname === '/api/image' && req.method === 'GET')
    return handleImage(req, res, ip, url);

  if (pathname === '/api/stream' && req.method === 'GET')
    return handleStream(req, res, ip, url);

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
