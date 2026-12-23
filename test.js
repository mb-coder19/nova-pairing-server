/* Integration test: node test.js — starts the server on a test port and
   runs the full TV <-> phone pairing flow for all four source types. */
'use strict';
process.env.PORT = '18787';
const assert = require('assert');
const { server } = require('./server.js');
const NovaCrypto = require('./public/crypto.js');
const BASE = 'http://127.0.0.1:18787';

async function json(method, path, body, headers) {
  const res = await fetch(BASE + path, {
    method,
    headers: { 'Content-Type': 'application/json', ...(headers || {}) },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const text = await res.text();
  return { status: res.status, data: text ? JSON.parse(text) : null, text };
}

(async () => {
  await new Promise((r) => server.listen(18787, r));
  try {
    const health = await json('GET', '/healthz');
    assert.strictEqual(health.status, 200);

    const samples = {
      'Stalker': { url: 'http://portal.example/c/', mac: '00:1A:79:11:22:33', name: 'Abo' },
      'Xtream': { url: 'http://server.example:8080', username: 'user', password: 's3cret!', name: 'Abo' },
      'M3U': { url: 'https://example.com/list.m3u', name: 'Liste' },
      'Direct link': { url: 'https://example.com/stream.m3u8', name: 'Stream' },
    };
    for (const [type, values] of Object.entries(samples)) {
      /* TV creates session + key (key only in QR fragment). */
      const created = await json('POST', '/api/sessions', { type });
      assert.strictEqual(created.status, 201, type + ' create');
      const { id, tvToken } = created.data;
      const key = NovaCrypto.randomBytes(32);

      /* Poll before phone submits: 204 waiting. */
      const waiting = await json('GET', '/api/sessions/' + id + '/payload',
        undefined, { 'X-TV-Token': tvToken });
      assert.strictEqual(waiting.status, 204, type + ' waiting');

      /* Wrong TV token: 403. */
      const forbidden = await json('GET', '/api/sessions/' + id + '/payload',
        undefined, { 'X-TV-Token': 'wrong' });
      assert.strictEqual(forbidden.status, 403, type + ' forbidden');

      /* Phone page is served. */
      const page = await fetch(BASE + '/p/' + id);
      assert.strictEqual(page.status, 200, type + ' phone page');
      assert.ok((await page.text()).includes('phone.js'));

      /* Phone encrypts + uploads; server must not see plaintext. */
      const payload = { type, ...values };
      const ciphertext = NovaCrypto.encrypt(key, JSON.stringify(payload), id);
      assert.ok(!ciphertext.includes(values.url), 'ciphertext hides url');
      const uploaded = await json('POST', '/api/sessions/' + id + '/payload',
        { ciphertext });
      assert.strictEqual(uploaded.status, 204, type + ' upload');

      /* Second upload rejected. */
      const again = await json('POST', '/api/sessions/' + id + '/payload',
        { ciphertext });
      assert.strictEqual(again.status, 409, type + ' one upload only');

      /* TV picks up once and decrypts. */
      const picked = await json('GET', '/api/sessions/' + id + '/payload',
        undefined, { 'X-TV-Token': tvToken });
      assert.strictEqual(picked.status, 200, type + ' pickup');
      const plain = JSON.parse(NovaCrypto.decrypt(key, picked.data.ciphertext, id));
      assert.deepStrictEqual(plain, payload, type + ' roundtrip');

      /* Session deleted after pickup. */
      const gone = await json('GET', '/api/sessions/' + id + '/payload',
        undefined, { 'X-TV-Token': tvToken });
      assert.strictEqual(gone.status, 410, type + ' deleted after pickup');
      console.log('ok -', type);
    }

    /* Unknown type + cancel flow. */
    assert.strictEqual((await json('POST', '/api/sessions', { type: 'Nope' })).status, 400);
    const created = await json('POST', '/api/sessions', { type: 'Xtream' });
    const cancelled = await json('DELETE', '/api/sessions/' + created.data.id,
      undefined, { 'X-TV-Token': created.data.tvToken });
    assert.strictEqual(cancelled.status, 204);
    console.log('ok - validation + cancel');
    console.log('ALL TESTS PASSED');
  } finally {
    server.close();
  }
})().catch((e) => { console.error(e); process.exit(1); });
