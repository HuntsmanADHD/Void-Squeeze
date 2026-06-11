/**
 * Small-payload latency bench — the chat-message hot path.
 * Measures ops/sec for typical message sizes. Run: node bench-small.js
 */
import { gzipSync, gunzipSync } from 'node:zlib';
import pako from 'pako';
import { gzipSync as fflateGzip } from 'fflate';
import { gzipCompress, gzipDecompress } from './Void-Squeeze.js';

function rng(seed) {
  let s = seed >>> 0 || 1;
  return () => {
    s ^= s << 13;
    s ^= s >>> 17;
    s ^= s << 5;
    return (s >>>= 0);
  };
}

const WORDS =
  'the quick brown fox jumps over lazy dog message channel relay onion encrypt sign verify community void chat user file image compress secure audit'.split(
    ' ',
  );

function textBytes(n, seed) {
  const r = rng(seed);
  let s = '';
  while (s.length < n) s += WORDS[r() % WORDS.length] + (r() % 13 === 0 ? '.\n' : ' ');
  return new TextEncoder().encode(s.slice(0, n));
}

function opsPerSec(fn, minMs = 400) {
  fn();
  fn();
  let ops = 0;
  const t0 = performance.now();
  let t = t0;
  while (t - t0 < minMs) {
    fn();
    ops++;
    t = performance.now();
  }
  return Math.round(ops / ((t - t0) / 1000));
}

console.log('payload     codec      comp ops/s   decomp ops/s');
console.log('-'.repeat(52));
for (const size of [256, 1024, 4096, 16384, 65536]) {
  const data = textBytes(size, size);
  const rows = [
    ['ours', () => gzipCompress(data, 6), (g) => gzipDecompress(g)],
    ['pako', () => pako.gzip(data, { level: 6 }), (g) => pako.ungzip(g)],
    ['fflate', () => fflateGzip(data, { level: 6 }), null],
    ['zlib-C', () => new Uint8Array(gzipSync(data, { level: 6 })), (g) => gunzipSync(g)],
  ];
  for (const [name, comp, decomp] of rows) {
    const gz = comp();
    const c = opsPerSec(comp);
    const d = decomp ? opsPerSec(() => decomp(gz)) : 0;
    console.log(
      `${String(size).padEnd(12)}${name.padEnd(11)}${String(c).padStart(8)}   ${decomp ? String(d).padStart(10) : '         -'}`,
    );
  }
  console.log('-'.repeat(52));
}
