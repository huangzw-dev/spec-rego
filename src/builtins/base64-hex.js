// L070-base64-hex: base64.encode, .decode, .is_valid, base64url.encode, .encode_no_pad, .decode, hex.encode, .decode
// (UTF-8 bytes in strings; Go encoding/base64 and encoding/hex semantics and error messages).

import { operandOf, builtinError } from '../core/operands.js';
import { defineBuiltin } from '../core/registry.js';

const STD = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
const URL = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';

/** The UTF-8 bytes of a JS string (a lone surrogate becomes U+FFFD, as Go's JSON decoding leaves it). */
function utf8Encode(s) {
  const bytes = [];
  for (const ch of s) {
    let cp = ch.codePointAt(0);
    if (cp >= 0xd800 && cp <= 0xdfff) cp = 0xfffd;
    if (cp < 0x80) bytes.push(cp);
    else if (cp < 0x800) bytes.push(0xc0 | (cp >> 6), 0x80 | (cp & 0x3f));
    else if (cp < 0x10000) bytes.push(0xe0 | (cp >> 12), 0x80 | ((cp >> 6) & 0x3f), 0x80 | (cp & 0x3f));
    else bytes.push(0xf0 | (cp >> 18), 0x80 | ((cp >> 12) & 0x3f), 0x80 | ((cp >> 6) & 0x3f), 0x80 | (cp & 0x3f));
  }
  return bytes;
}

/** Bytes as a Go string read back: valid UTF-8 sequences decode, each invalid byte becomes U+FFFD. */
function utf8Decode(bytes) {
  let out = '';
  let i = 0;
  while (i < bytes.length) {
    const b = bytes[i];
    let len = 0;
    let cp = 0;
    let min = 0;
    if (b < 0x80) { len = 1; cp = b; }
    else if (b >= 0xc2 && b <= 0xdf) { len = 2; cp = b & 0x1f; min = 0x80; }
    else if (b >= 0xe0 && b <= 0xef) { len = 3; cp = b & 0x0f; min = 0x800; }
    else if (b >= 0xf0 && b <= 0xf4) { len = 4; cp = b & 0x07; min = 0x10000; }
    let ok = len > 0 && i + len <= bytes.length;
    if (ok) {
      for (let j = 1; j < len; j++) {
        const c = bytes[i + j];
        if ((c & 0xc0) !== 0x80) { ok = false; break; }
        cp = (cp << 6) | (c & 0x3f);
      }
      if (cp < min || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff)) ok = false;
    }
    if (!ok) { out += '\ufffd'; i += 1; }
    else { out += String.fromCodePoint(cp); i += len; }
  }
  return out;
}

function b64Encode(bytes, alphabet, pad) {
  let out = '';
  for (let i = 0; i < bytes.length; i += 3) {
    const a = bytes[i];
    const b = i + 1 < bytes.length ? bytes[i + 1] : 0;
    const c = i + 2 < bytes.length ? bytes[i + 2] : 0;
    out += alphabet[a >> 2] + alphabet[((a & 3) << 4) | (b >> 4)];
    out += i + 1 < bytes.length ? alphabet[((b & 15) << 2) | (c >> 6)] : (pad ? '=' : '');
    out += i + 2 < bytes.length ? alphabet[c & 63] : (pad ? '=' : '');
  }
  return out;
}

/**
 * Go's base64 decode: \r and \n are skipped; padded input must be correctly padded, raw input must not be.
 * Returns {bytes} or {error: offset} (Go's CorruptInputError offset in the original string).
 */
function b64Decode(text, alphabet, padded) {
  const vals = [];
  const offsets = [];
  let padAt = -1;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (ch === '\r' || ch === '\n') continue;
    if (ch === '=') {
      if (!padded || (padAt === -1 && vals.length % 4 < 2)) return { error: i };
      if (padAt === -1) padAt = i;
      vals.push(-1);
      offsets.push(i);
      continue;
    }
    if (padAt !== -1) return { error: padAt };
    const v = alphabet.indexOf(ch);
    if (v === -1) return { error: i };
    vals.push(v);
    offsets.push(i);
  }
  const rem = vals.length % 4;
  if (padded) {
    if (rem !== 0) return { error: offsets.length ? offsets[vals.length - rem] : 0 };
    const pads = vals.filter((v) => v === -1).length;
    if (pads > 2) return { error: padAt };
  } else if (rem === 1) {
    return { error: offsets[vals.length - 1] };
  }
  const bytes = [];
  for (let i = 0; i < vals.length; i += 4) {
    const q = vals.slice(i, i + 4);
    const n = (q[0] << 18) | ((q[1] ?? 0) << 12) | (((q[2] ?? 0) & 63) << 6) | ((q[3] ?? 0) & 63);
    bytes.push((n >> 16) & 255);
    if (q.length > 2 && q[2] !== -1) bytes.push((n >> 8) & 255);
    if (q.length > 3 && q[3] !== -1) bytes.push(n & 255);
  }
  return { bytes };
}

function decodeOrThrow(name, text, alphabet, padded) {
  const r = b64Decode(text, alphabet, padded);
  if (r.error !== undefined) throw builtinError(name, `illegal base64 data at input byte ${r.error}`);
  return r.bytes;
}

const str = (name, args) => operandOf(name, 1, args[0], 'string');

defineBuiltin('base64.encode', { fn: (args) => b64Encode(utf8Encode(str('base64.encode', args)), STD, true) });
defineBuiltin('base64.decode', {
  fn: (args) => utf8Decode(decodeOrThrow('base64.decode', str('base64.decode', args), STD, true)),
});
defineBuiltin('base64.is_valid', {
  fn: (args) => {
    const s = str('base64.is_valid', args);
    return s.length % 4 === 0 && b64Decode(s, STD, true).error === undefined;
  },
});
defineBuiltin('base64url.encode', { fn: (args) => b64Encode(utf8Encode(str('base64url.encode', args)), URL, true) });
defineBuiltin('base64url.encode_no_pad', {
  fn: (args) => b64Encode(utf8Encode(str('base64url.encode_no_pad', args)), URL, false),
});
defineBuiltin('base64url.decode', {
  fn: (args) => {
    const s = str('base64url.decode', args);
    const padded = b64Decode(s, URL, true);
    if (padded.error === undefined) return utf8Decode(padded.bytes);
    return utf8Decode(decodeOrThrow('base64url.decode', s, URL, false));
  },
});

defineBuiltin('hex.encode', {
  fn: (args) => utf8Encode(str('hex.encode', args)).map((b) => b.toString(16).padStart(2, '0')).join(''),
});
defineBuiltin('hex.decode', {
  fn: (args) => {
    const s = str('hex.decode', args);
    const bytes = [];
    for (let i = 0; i + 1 < s.length; i += 2) {
      const pair = s.slice(i, i + 2);
      if (!/^[0-9a-fA-F]{2}$/.test(pair)) {
        const bad = /[0-9a-fA-F]/.test(pair[0]) ? pair[1] : pair[0];
        const cp = bad.codePointAt(0);
        const shown = cp >= 0x20 && cp !== 0x7f ? ` '${bad}'` : '';
        throw builtinError('hex.decode', `encoding/hex: invalid byte: U+${cp.toString(16).toUpperCase().padStart(4, '0')}${shown}`);
      }
      bytes.push(parseInt(pair, 16));
    }
    if (s.length % 2 === 1) throw builtinError('hex.decode', 'encoding/hex: odd length hex string');
    return utf8Decode(bytes);
  },
});

// base64UrlDecode(text): the bytes of the base64url `text`, padded or not, or null.
export function base64UrlDecode(text) {
  const padded = b64Decode(text, URL, true);
  if (padded.error === undefined) return padded.bytes;
  const raw = b64Decode(text, URL, false);
  return raw.error === undefined ? raw.bytes : null;
}
