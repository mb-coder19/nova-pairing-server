/* NOVA pairing crypto: ChaCha20-Poly1305 AEAD (RFC 8439) in plain JS.
   Why plain JS: crypto.subtle is not available in every TV web engine /
   non-secure context, and the TV must decrypt what the phone encrypted.
   The key travels only inside the QR code fragment (#k=...), which the
   browser never sends to the server. The pairing server therefore only
   ever stores ciphertext it cannot read.
   Shared verbatim by: phone page, Samsung Tizen app, preview, tests. */
(function (root) {
  'use strict';

  function rotl(v, c) { return ((v << c) | (v >>> (32 - c))) >>> 0; }
  function quarterRound(x, a, b, c, d) {
    x[a] = (x[a] + x[b]) >>> 0; x[d] = rotl(x[d] ^ x[a], 16);
    x[c] = (x[c] + x[d]) >>> 0; x[b] = rotl(x[b] ^ x[c], 12);
    x[a] = (x[a] + x[b]) >>> 0; x[d] = rotl(x[d] ^ x[a], 8);
    x[c] = (x[c] + x[d]) >>> 0; x[b] = rotl(x[b] ^ x[c], 7);
  }
  function load32(bytes, i) {
    return (bytes[i] | (bytes[i + 1] << 8) | (bytes[i + 2] << 16) |
      (bytes[i + 3] << 24)) >>> 0;
  }
  function store32(out, i, v) {
    out[i] = v & 0xff; out[i + 1] = (v >>> 8) & 0xff;
    out[i + 2] = (v >>> 16) & 0xff; out[i + 3] = (v >>> 24) & 0xff;
  }
  var CONSTANTS = [0x61707865, 0x3320646e, 0x79622d32, 0x6b206574];

  function chachaBlock(key, counter, nonce) {
    var state = new Array(16), work = new Array(16), out = new Uint8Array(64);
    var i;
    for (i = 0; i < 4; i++) state[i] = CONSTANTS[i];
    for (i = 0; i < 8; i++) state[4 + i] = load32(key, i * 4);
    state[12] = counter >>> 0;
    for (i = 0; i < 3; i++) state[13 + i] = load32(nonce, i * 4);
    for (i = 0; i < 16; i++) work[i] = state[i];
    for (i = 0; i < 10; i++) {
      quarterRound(work, 0, 4, 8, 12); quarterRound(work, 1, 5, 9, 13);
      quarterRound(work, 2, 6, 10, 14); quarterRound(work, 3, 7, 11, 15);
      quarterRound(work, 0, 5, 10, 15); quarterRound(work, 1, 6, 11, 12);
      quarterRound(work, 2, 7, 8, 13); quarterRound(work, 3, 4, 9, 14);
    }
    for (i = 0; i < 16; i++)
      store32(out, i * 4, (work[i] + state[i]) >>> 0);
    return out;
  }

  function chacha20Xor(key, nonce, counter, data) {
    var out = new Uint8Array(data.length);
    var block = null;
    for (var i = 0; i < data.length; i++) {
      if (i % 64 === 0) block = chachaBlock(key, counter + i / 64, nonce);
      out[i] = data[i] ^ block[i % 64];
    }
    return out;
  }

  /* Poly1305 with BigInt: short, exact, fast enough for tiny payloads. */
  function poly1305Tag(msg, key32) {
    var P = (1n << 130n) - 5n;
    var r = 0n, s = 0n, i;
    for (i = 15; i >= 0; i--) r = (r << 8n) | BigInt(key32[i]);
    r &= 0x0ffffffc0ffffffc0ffffffc0fffffffn;
    for (i = 31; i >= 16; i--) s = (s << 8n) | BigInt(key32[i]);
    var acc = 0n;
    for (var off = 0; off < msg.length; off += 16) {
      var len = Math.min(16, msg.length - off);
      var n = 0n;
      for (i = len - 1; i >= 0; i--) n = (n << 8n) | BigInt(msg[off + i]);
      n |= 1n << BigInt(len * 8);
      acc = ((acc + n) * r) % P;
    }
    acc = (acc + s) % (1n << 128n);
    var tag = new Uint8Array(16);
    for (i = 0; i < 16; i++) { tag[i] = Number(acc & 0xffn); acc >>= 8n; }
    return tag;
  }

  function pad16(len) { return len % 16 === 0 ? 0 : 16 - (len % 16); }
  function macData(aad, ciphertext) {
    var total = aad.length + pad16(aad.length) + ciphertext.length +
      pad16(ciphertext.length) + 16;
    var out = new Uint8Array(total);
    var pos = 0;
    out.set(aad, pos); pos += aad.length + pad16(aad.length);
    out.set(ciphertext, pos); pos += ciphertext.length + pad16(ciphertext.length);
    store32(out, pos, aad.length); store32(out, pos + 4, 0);
    store32(out, pos + 8, ciphertext.length); store32(out, pos + 12, 0);
    return out;
  }

  function utf8Encode(str) {
    if (typeof TextEncoder !== 'undefined') return new TextEncoder().encode(str);
    var utf8 = unescape(encodeURIComponent(str));
    var out = new Uint8Array(utf8.length);
    for (var i = 0; i < utf8.length; i++) out[i] = utf8.charCodeAt(i);
    return out;
  }
  function utf8Decode(bytes) {
    if (typeof TextDecoder !== 'undefined') return new TextDecoder().decode(bytes);
    var s = '';
    for (var i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
    return decodeURIComponent(escape(s));
  }

  var B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
  function b64urlEncode(bytes) {
    var out = '';
    for (var i = 0; i < bytes.length; i += 3) {
      var a = bytes[i], b = bytes[i + 1], c = bytes[i + 2];
      out += B64[a >> 2];
      out += B64[((a & 3) << 4) | ((b || 0) >> 4)];
      if (b !== undefined) out += B64[((b & 15) << 2) | ((c || 0) >> 6)];
      if (c !== undefined) out += B64[c & 63];
    }
    return out;
  }
  function b64urlDecode(str) {
    str = String(str).replace(/[^A-Za-z0-9\-_]/g, '');
    var out = [], acc = 0, bits = 0;
    for (var i = 0; i < str.length; i++) {
      acc = (acc << 6) | B64.indexOf(str[i]); bits += 6;
      if (bits >= 8) { bits -= 8; out.push((acc >> bits) & 0xff); }
    }
    return new Uint8Array(out);
  }

  function randomBytes(n) {
    var out = new Uint8Array(n);
    var c = root.crypto || (typeof crypto !== 'undefined' ? crypto : null);
    if (c && c.getRandomValues) { c.getRandomValues(out); return out; }
    throw new Error('No secure random source');
  }

  /* encrypt(keyBytes32, plaintextString, aadString)
     -> base64url(nonce[12] || ciphertext || tag[16]) */
  function encrypt(key, plaintext, aad) {
    var nonce = randomBytes(12);
    var data = utf8Encode(plaintext);
    var aadBytes = utf8Encode(aad || '');
    var otk = chachaBlock(key, 0, nonce).slice(0, 32);
    var ciphertext = chacha20Xor(key, nonce, 1, data);
    var tag = poly1305Tag(macData(aadBytes, ciphertext), otk);
    var out = new Uint8Array(12 + ciphertext.length + 16);
    out.set(nonce, 0); out.set(ciphertext, 12);
    out.set(tag, 12 + ciphertext.length);
    return b64urlEncode(out);
  }

  function decrypt(key, encoded, aad) {
    var raw = b64urlDecode(encoded);
    if (raw.length < 12 + 16) throw new Error('Payload too short');
    var nonce = raw.slice(0, 12);
    var ciphertext = raw.slice(12, raw.length - 16);
    var tag = raw.slice(raw.length - 16);
    var otk = chachaBlock(key, 0, nonce).slice(0, 32);
    var expected = poly1305Tag(macData(utf8Encode(aad || ''), ciphertext), otk);
    var diff = 0;
    for (var i = 0; i < 16; i++) diff |= tag[i] ^ expected[i];
    if (diff !== 0) throw new Error('Authentication failed');
    return utf8Decode(chacha20Xor(key, nonce, 1, ciphertext));
  }

  var api = {
    encrypt: encrypt, decrypt: decrypt,
    b64urlEncode: b64urlEncode, b64urlDecode: b64urlDecode,
    randomBytes: randomBytes,
    _chachaBlock: chachaBlock, _poly1305Tag: poly1305Tag,
    _chacha20Xor: chacha20Xor, _macData: macData,
  };
  root.NovaCrypto = api;
  if (typeof module !== 'undefined' && module.exports) module.exports = api;
})(typeof window !== 'undefined' ? window : globalThis);
