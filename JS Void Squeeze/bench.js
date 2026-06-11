/**
 * Benchmark: our pure-TS codec vs node:zlib (native C, reference only).
 *
 * Run: node bench.ts [file...]
 * With no args, runs on synthetic corpora that mimic chat payloads.
 */
import { gzipSync, gunzipSync } from 'node:zlib';
import { readFileSync } from 'node:fs';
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
const WORDS = 'the of and a to in is you that it he was for on are as with his they I at be this have from or one had by word but not what all were we when your can said there use an each which she do how their if will up other about out many then them these so some her would make like him into time has look two more write go see number no way could people my than first water been call who oil its now find long down day did get come made may part'.split(' ');
function makeText(n) {
    const r = rng(1);
    let s = '';
    while (s.length < n)
        s += WORDS[r() % WORDS.length] + (r() % 15 === 0 ? '.\n' : ' ');
    return new TextEncoder().encode(s.slice(0, n));
}
function makeJson(n) {
    const r = rng(2);
    const rows = [];
    let len = 0;
    while (len < n) {
        const row = JSON.stringify({
            id: r() % 1000000,
            user: `user_${r() % 500}`,
            channel: `channel-${r() % 20}`,
            ts: 1760000000 + (r() % 10000000),
            kind: ['message', 'join', 'leave', 'react'][r() % 4],
            body: WORDS.slice(r() % 50, (r() % 50) + (r() % 12)).join(' '),
        });
        rows.push(row);
        len += row.length + 1;
    }
    return new TextEncoder().encode(rows.join('\n').slice(0, n));
}
function makeBinary(n) {
    // structured binary: record-ish layout with repeated headers + noise
    const r = rng(3);
    const b = new Uint8Array(n);
    let i = 0;
    while (i < n) {
        const hdr = [0xde, 0xad, 0xbe, 0xef, r() % 4, 0, 0, 1];
        for (const v of hdr) {
            if (i >= n)
                break;
            b[i++] = v;
        }
        const payload = (r() % 200) + 20;
        for (let k = 0; k < payload && i < n; k++)
            b[i++] = (r() % 16) * 17; // low-entropy bytes
    }
    return b;
}
function makeRandom(n) {
    const r = rng(4);
    const b = new Uint8Array(n);
    for (let i = 0; i < n; i++)
        b[i] = r() & 0xff;
    return b;
}
const corpora = [];
const files = process.argv.slice(2);
if (files.length > 0) {
    for (const f of files)
        corpora.push({ name: f, data: new Uint8Array(readFileSync(f)) });
}
else {
    corpora.push({ name: 'text 1MiB', data: makeText(1 << 20) });
    corpora.push({ name: 'json 1MiB', data: makeJson(1 << 20) });
    corpora.push({ name: 'binary 1MiB', data: makeBinary(1 << 20) });
    corpora.push({ name: 'random 1MiB', data: makeRandom(1 << 20) });
    corpora.push({ name: 'text 32KiB', data: makeText(32 << 10) });
}
function time(fn) {
    // warmup, then median of 5
    fn();
    fn();
    const times = [];
    for (let k = 0; k < 5; k++) {
        const t0 = process.hrtime.bigint();
        fn();
        times.push(Number(process.hrtime.bigint() - t0) / 1e6);
    }
    times.sort((a, b) => a - b);
    return times[2];
}
const mbps = (bytes, ms) => ((bytes / 1048576 / (ms / 1000)) || 0).toFixed(1).padStart(7);
console.log('corpus            codec        level   ratio   comp MB/s   decomp MB/s');
console.log('-'.repeat(72));
for (const { name, data } of corpora) {
    for (const level of [1, 6, 9]) {
        let ours;
        const tc = time(() => {
            ours = gzipCompress(data, level);
        });
        const td = time(() => gzipDecompress(ours));
        console.log(`${name.padEnd(18)}ours         ${level}       ${(ours.length / Math.max(1, data.length)).toFixed(3)}   ${mbps(data.length, tc)}     ${mbps(data.length, td)}`);
        let ref;
        const tcz = time(() => {
            ref = gzipSync(data, { level });
        });
        const tdz = time(() => gunzipSync(ref));
        console.log(`${name.padEnd(18)}zlib(native) ${level}       ${(ref.length / Math.max(1, data.length)).toFixed(3)}   ${mbps(data.length, tcz)}     ${mbps(data.length, tdz)}`);
    }
    console.log('-'.repeat(72));
}
