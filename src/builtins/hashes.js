// L086-hashes: crypto.md5, crypto.sha1, crypto.sha256 in plain JavaScript (OPA v1.23.0 semantics: the
// lowercase hex digest of the string's UTF-8 bytes). Also exports digest(algorithm, bytes) for L087-hmac.

import { operandOf } from '../core/operands.js';
import { defineBuiltin } from '../core/registry.js';

const rotl = (x, n) => (x << n) | (x >>> (32 - n));
const rotr = (x, n) => (x >>> n) | (x << (32 - n));

/** The UTF-8 bytes of a JS string (a lone surrogate becomes U+FFFD, as Go's JSON decoding leaves it). */
function utf8Bytes(s) {
  const out = [];
  for (const ch of s) {
    let cp = ch.codePointAt(0);
    if (cp >= 0xd800 && cp <= 0xdfff) cp = 0xfffd;
    const extra = cp < 0x80 ? 0 : cp < 0x800 ? 1 : cp < 0x10000 ? 2 : 3;
    out.push([0, 0xc0, 0xe0, 0xf0][extra] | (cp >> (6 * extra)));
    for (let k = extra - 1; k >= 0; k -= 1) out.push(0x80 | ((cp >> (6 * k)) & 0x3f));
  }
  return Uint8Array.from(out);
}

/**
 * `bytes` padded to a whole number of 64-byte blocks (MD5, SHA-1 and SHA-256 all pad alike): a 0x80 byte,
 * zero bytes, then the original bit length in the last 8 bytes, little-endian for MD5, big-endian else.
 */
function padded(bytes, little) {
  const total = Math.ceil((bytes.length + 9) / 64) * 64;
  const msg = new Uint8Array(total);
  msg.set(bytes);
  msg[bytes.length] = 0x80;
  const hi = Math.floor(bytes.length / 0x20000000);
  const lo = (bytes.length % 0x20000000) * 8;
  const len = [hi >>> 24, hi >>> 16, hi >>> 8, hi, lo >>> 24, lo >>> 16, lo >>> 8, lo].map((b) => b & 0xff);
  msg.set(little ? len.reverse() : len, total - 8);
  return msg;
}

/** The 16 words of the block at `off`, read little- or big-endian. */
function blockWords(msg, off, little) {
  const w = [];
  for (let i = 0; i < 16; i += 1) {
    const j = off + i * 4;
    w.push(little
      ? msg[j] | (msg[j + 1] << 8) | (msg[j + 2] << 16) | (msg[j + 3] << 24)
      : (msg[j] << 24) | (msg[j + 1] << 16) | (msg[j + 2] << 8) | msg[j + 3]);
  }
  return w;
}

/** The digest bytes of the state words, written little- or big-endian. */
function stateBytes(state, little) {
  const out = new Uint8Array(state.length * 4);
  state.forEach((word, i) => {
    const bytes = [word >>> 24, word >>> 16, word >>> 8, word].map((b) => b & 0xff);
    out.set(little ? bytes.reverse() : bytes, i * 4);
  });
  return out;
}

// MD5's per-step constants are floor(abs(sin(i + 1)) * 2^32); its shift amounts repeat every four steps
// within each of the four rounds.
const MD5_K = Array.from({ length: 64 }, (_, i) => Math.floor(Math.abs(Math.sin(i + 1)) * 0x100000000));
const MD5_S = [[7, 12, 17, 22], [5, 9, 14, 20], [4, 11, 16, 23], [6, 10, 15, 21]];

function md5(bytes) {
  const msg = padded(bytes, true);
  const state = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476];
  for (let off = 0; off < msg.length; off += 64) {
    const m = blockWords(msg, off, true);
    let [a, b, c, d] = state;
    for (let i = 0; i < 64; i += 1) {
      const round = i >> 4;
      let f;
      let g;
      if (round === 0) { f = (b & c) | (~b & d); g = i; }
      else if (round === 1) { f = (d & b) | (~d & c); g = (5 * i + 1) % 16; }
      else if (round === 2) { f = b ^ c ^ d; g = (3 * i + 5) % 16; }
      else { f = c ^ (b | ~d); g = (7 * i) % 16; }
      const next = (b + rotl((a + f + MD5_K[i] + m[g]) | 0, MD5_S[round][i % 4])) | 0;
      [a, b, c, d] = [d, next, b, c];
    }
    for (let i = 0; i < 4; i += 1) state[i] = (state[i] + [a, b, c, d][i]) | 0;
  }
  return stateBytes(state, true);
}

const SHA1_K = [0x5a827999, 0x6ed9eba1, 0x8f1bbcdc, 0xca62c1d6];

function sha1(bytes) {
  const msg = padded(bytes, false);
  const state = [0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0];
  for (let off = 0; off < msg.length; off += 64) {
    const w = blockWords(msg, off, false);
    for (let i = 16; i < 80; i += 1) w.push(rotl(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1));
    let [a, b, c, d, e] = state;
    for (let i = 0; i < 80; i += 1) {
      const round = Math.floor(i / 20);
      let f;
      if (round === 0) f = (b & c) | (~b & d);
      else if (round === 1) f = b ^ c ^ d;
      else if (round === 2) f = (b & c) | (b & d) | (c & d);
      else f = b ^ c ^ d;
      const next = (rotl(a, 5) + f + e + SHA1_K[round] + w[i]) | 0;
      [a, b, c, d, e] = [next, a, rotl(b, 30), c, d];
    }
    for (let i = 0; i < 5; i += 1) state[i] = (state[i] + [a, b, c, d, e][i]) | 0;
  }
  return stateBytes(state, false);
}

/** The first `n` primes, by trial division against the ones already found. */
function firstPrimes(n) {
  const primes = [];
  for (let candidate = 2; primes.length < n; candidate += 1) {
    if (primes.every((p) => p * p > candidate || candidate % p !== 0)) primes.push(candidate);
  }
  return primes;
}

// SHA-256's constants are the fractional parts of the cube roots of the first 64 primes, scaled by 2^32;
// its initial state is the same of the square roots of the first 8 primes.
const PRIMES = firstPrimes(64);
const fracWord = (x) => Math.floor((x % 1) * 0x100000000);
const SHA256_K = PRIMES.map((p) => fracWord(Math.cbrt(p)));
const SHA256_H = PRIMES.slice(0, 8).map((p) => fracWord(Math.sqrt(p)));

function sha256(bytes) {
  const msg = padded(bytes, false);
  const state = [...SHA256_H];
  for (let off = 0; off < msg.length; off += 64) {
    const w = blockWords(msg, off, false);
    for (let i = 16; i < 64; i += 1) {
      const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w.push((w[i - 16] + s0 + w[i - 7] + s1) | 0);
    }
    let [a, b, c, d, e, f, g, h] = state;
    for (let i = 0; i < 64; i += 1) {
      const bigS1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
      const ch = (e & f) ^ (~e & g);
      const t1 = (h + bigS1 + ch + SHA256_K[i] + w[i]) | 0;
      const bigS0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (bigS0 + maj) | 0;
      [a, b, c, d, e, f, g, h] = [(t1 + t2) | 0, a, b, c, (d + t1) | 0, e, f, g];
    }
    const after = [a, b, c, d, e, f, g, h];
    for (let i = 0; i < 8; i += 1) state[i] = (state[i] + after[i]) | 0;
  }
  return stateBytes(state, false);
}

const ALGORITHMS = new Map([['md5', md5], ['sha1', sha1], ['sha256', sha256]]);

/**
 * digest(algorithm, bytes): the digest (a Uint8Array) of `bytes` under 'md5', 'sha1' or 'sha256'.
 * `bytes` may be a Uint8Array or a plain array of byte values.
 */
export function digest(algorithm, bytes) {
  const fn = ALGORITHMS.get(algorithm);
  if (fn === undefined) throw new Error(`unknown digest algorithm: ${algorithm}`);
  return fn(bytes instanceof Uint8Array ? bytes : Uint8Array.from(bytes));
}

for (const algorithm of ALGORITHMS.keys()) {
  const name = `crypto.${algorithm}`;
  defineBuiltin(name, {
    fn: (args) => [...digest(algorithm, utf8Bytes(operandOf(name, 1, args[0], 'string')))]
      .map((b) => b.toString(16).padStart(2, '0'))
      .join(''),
  });
}
