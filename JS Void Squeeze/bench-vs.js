/**
 * Head-to-head: our zero-dep codec vs the popular pure-JS compression
 * libraries (pako = zlib port, fflate = fastest JS impl) and native zlib.
 * All competitors are devDependencies of this sandbox only — benchmarking
 * tools, nothing ships.
 *
 * Run: node bench-vs.ts [file...]
 */
import { gzipSync as zlibGzip, gunzipSync as zlibGunzip } from 'node:zlib';
import { readFileSync } from 'node:fs';
import pako from 'pako';
import { gzipSync as fflateGzip, gunzipSync as fflateGunzip } from 'fflate';
import { gzipCompress, gzipDecompress } from './Void-Squeeze.js';
const codecs = [
    ...[1, 6, 9].map((lv) => ({
        name: `ours L${lv}`,
        comp: (d) => gzipCompress(d, lv),
        decomp: (d) => gzipDecompress(d),
    })),
    ...[1, 6, 9].map((lv) => ({
        name: `pako L${lv}`,
        comp: (d) => pako.gzip(d, { level: lv }),
        decomp: (d) => pako.ungzip(d),
    })),
    ...[1, 6, 9].map((lv) => ({
        name: `fflate L${lv}`,
        comp: (d) => fflateGzip(d, { level: lv }),
        decomp: (d) => fflateGunzip(d),
    })),
    {
        name: 'zlib-C L6',
        comp: (d) => new Uint8Array(zlibGzip(d, { level: 6 })),
        decomp: (d) => new Uint8Array(zlibGunzip(d)),
    },
];
function median(fn, reps) {
    fn();
    fn();
    const t = [];
    for (let k = 0; k < reps; k++) {
        const t0 = process.hrtime.bigint();
        fn();
        t.push(Number(process.hrtime.bigint() - t0) / 1e6);
    }
    t.sort((a, b) => a - b);
    return t[Math.floor(t.length / 2)];
}
const files = process.argv.slice(2);
if (files.length === 0) {
    console.error('usage: node bench-vs.ts <file> [file...]');
    process.exit(1);
}
for (const f of files) {
    const data = new Uint8Array(readFileSync(f));
    console.log(`\n=== ${f} (${(data.length / 1024).toFixed(0)} KiB) ===`);
    console.log('codec        ratio    comp MB/s   decomp MB/s');
    for (const c of codecs) {
        let gz;
        const tc = median(() => {
            gz = c.comp(data);
        }, 5);
        // verify round-trip before trusting the numbers
        const back = c.decomp(gz);
        if (back.length !== data.length)
            throw new Error(`${c.name} roundtrip!`);
        const td = median(() => c.decomp(gz), 5);
        const mbps = (ms) => (data.length / 1048576 / (ms / 1000)).toFixed(1).padStart(8);
        console.log(`${c.name.padEnd(13)}${(gz.length / data.length).toFixed(4)}  ${mbps(tc)}    ${mbps(td)}`);
    }
}
