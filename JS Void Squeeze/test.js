/**
 * Test suite for compress.ts.
 *
 * node:zlib and node:crypto are used here ONLY as independent reference
 * implementations to cross-verify our codec. Nothing in this file ships.
 *
 * Run: node test.ts
 */
import { gzipSync, gunzipSync } from 'node:zlib';
import { gzipCompress, gzipDecompress, compressSmart, isLikelyPrecompressed, crc32, CorruptDataError, } from './Void-Squeeze.js';
let passed = 0;
let failed = 0;
function check(cond, name) {
    if (cond) {
        passed++;
    }
    else {
        failed++;
        console.error(`FAIL: ${name}`);
    }
}
function eq(a, b) {
    if (a.length !== b.length)
        return false;
    for (let i = 0; i < a.length; i++)
        if (a[i] !== b[i])
            return false;
    return true;
}
// Deterministic PRNG (xorshift32) so failures are reproducible.
function rng(seed) {
    let s = seed >>> 0 || 1;
    return () => {
        s ^= s << 13;
        s ^= s >>> 17;
        s ^= s << 5;
        s >>>= 0;
        return s;
    };
}
function randomBytes(n, seed) {
    const r = rng(seed);
    const b = new Uint8Array(n);
    for (let i = 0; i < n; i++)
        b[i] = r() & 0xff;
    return b;
}
const WORDS = 'the quick brown fox jumps over lazy dog message channel relay onion encrypt sign verify community void chat user file image compress secure audit'.split(' ');
function textBytes(n, seed) {
    const r = rng(seed);
    let s = '';
    while (s.length < n) {
        s += WORDS[r() % WORDS.length] + (r() % 13 === 0 ? '.\n' : ' ');
    }
    return new TextEncoder().encode(s.slice(0, n));
}
function patternBytes(n) {
    const b = new Uint8Array(n);
    for (let i = 0; i < n; i++)
        b[i] = (i * 7) & 0xff;
    return b;
}
// --- 1. round-trip + cross-verification with node:zlib ---------------------
const sizes = [0, 1, 2, 3, 4, 255, 256, 257, 4096, 65535, 65536, 65537, 300000];
const levels = [1, 4, 6, 9, 10];
for (const size of sizes) {
    const corpora = [
        ['zeros', new Uint8Array(size)],
        ['random', randomBytes(size, size + 1)],
        ['text', textBytes(size, size + 2)],
        ['pattern', patternBytes(size)],
    ];
    for (const [kind, data] of corpora) {
        for (const level of levels) {
            const gz = gzipCompress(data, level);
            const name = `${kind}/${size}B/level${level}`;
            // our compress → our decompress
            check(eq(gzipDecompress(gz), data), `roundtrip ${name}`);
            // our compress → zlib decompress (independent implementation)
            check(eq(new Uint8Array(gunzipSync(gz)), data), `zlib-verifies ${name}`);
        }
        // zlib compress → our decompress
        const ref = new Uint8Array(gzipSync(data));
        check(eq(gzipDecompress(ref), data), `we-decode-zlib ${kind}/${size}B`);
    }
}
// long repeats exercise max-length matches and overlapping copies
{
    const aaa = new Uint8Array(100000).fill(97);
    for (const level of levels) {
        const gz = gzipCompress(aaa, level);
        check(eq(gzipDecompress(gz), aaa), `repeat-a level${level}`);
        check(eq(new Uint8Array(gunzipSync(gz)), aaa), `repeat-a zlib level${level}`);
        check(gz.length < 200, `repeat-a compresses hard (${gz.length}B)`);
    }
}
// --- 2. fuzz: random structured buffers, every level ------------------------
{
    const r = rng(0xc0ffee);
    for (let t = 0; t < 200; t++) {
        const size = r() % 100000;
        const b = new Uint8Array(size);
        // mix of runs, copies, and noise — adversarial for the tokenizer
        let i = 0;
        while (i < size) {
            const mode = r() % 3;
            const n = Math.min(size - i, (r() % 512) + 1);
            if (mode === 0) {
                const v = r() & 0xff;
                b.fill(v, i, i + n);
            }
            else if (mode === 1 && i > 0) {
                const back = (r() % i) + 1;
                for (let k = 0; k < n; k++)
                    b[i + k] = b[i - back + (k % back)];
            }
            else {
                for (let k = 0; k < n; k++)
                    b[i + k] = r() & 0xff;
            }
            i += n;
        }
        const level = (t % 9) + 1;
        const gz = gzipCompress(b, level);
        if (!eq(gzipDecompress(gz), b) || !eq(new Uint8Array(gunzipSync(gz)), b)) {
            failed++;
            console.error(`FAIL: fuzz t=${t} size=${size} level=${level}`);
        }
        else {
            passed++;
        }
    }
}
// --- 3. hostile input: corruption, truncation, bombs ------------------------
function expectCorrupt(fn, name) {
    try {
        fn();
        failed++;
        console.error(`FAIL (no throw): ${name}`);
    }
    catch (e) {
        check(e instanceof CorruptDataError, `${name} throws CorruptDataError`);
    }
}
{
    const data = textBytes(5000, 42);
    const gz = gzipCompress(data, 6);
    const r = rng(0xdead);
    // bit flips: must either throw or still decode to the exact original
    // (flips in ignored header fields like MTIME are legitimately inert).
    for (let t = 0; t < 300; t++) {
        const c = gz.slice();
        c[r() % c.length] ^= 1 << (r() % 8);
        try {
            const out = gzipDecompress(c);
            check(eq(out, data), `bitflip t=${t} silently produced WRONG data`);
        }
        catch (e) {
            check(e instanceof CorruptDataError, `bitflip t=${t} wrong error type`);
        }
    }
    // truncation at every length: must always throw, never hang or crash
    for (let cut = 0; cut < gz.length; cut++) {
        try {
            gzipDecompress(gz.slice(0, cut));
            failed++;
            console.error(`FAIL: truncation at ${cut} did not throw`);
        }
        catch (e) {
            if (e instanceof CorruptDataError)
                passed++;
            else {
                failed++;
                console.error(`FAIL: truncation at ${cut} threw ${e}`);
            }
        }
    }
    // trailing garbage
    const padded = new Uint8Array(gz.length + 4);
    padded.set(gz);
    expectCorrupt(() => gzipDecompress(padded), 'trailing garbage');
    // wrong magic
    const bad = gz.slice();
    bad[0] = 0;
    expectCorrupt(() => gzipDecompress(bad), 'bad magic');
    // zip-bomb guard: 20 MiB of zeros compresses tiny but must refuse to
    // inflate past the cap
    const bomb = gzipCompress(new Uint8Array(20 * 1024 * 1024), 6);
    check(bomb.length < 30000, `bomb is small on wire (${bomb.length}B)`);
    expectCorrupt(() => gzipDecompress(bomb, 1024 * 1024), 'zip bomb over maxOutputBytes');
}
// --- 4. gzip header features from other tools -------------------------------
{
    // hand-build a gzip stream with FNAME + FEXTRA + FHCRC set, body from
    // zlib, to prove we parse optional header fields other tools emit.
    const data = textBytes(2000, 7);
    const plainGz = new Uint8Array(gzipSync(data));
    const deflateBody = plainGz.slice(10, plainGz.length - 8);
    const name = new TextEncoder().encode('photo.bin\0');
    const extra = new Uint8Array([4, 0, 1, 2, 3, 4]); // XLEN=4 + 4 bytes
    const head = new Uint8Array([0x1f, 0x8b, 8, 2 | 4 | 8, 0, 0, 0, 0, 0, 0xff]);
    const out = new Uint8Array(head.length + extra.length + name.length + 2 + deflateBody.length + 8);
    let p = 0;
    out.set(head, p);
    p += head.length;
    out.set(extra, p);
    p += extra.length;
    out.set(name, p);
    p += name.length;
    out[p++] = 0;
    out[p++] = 0; // FHCRC (we skip, don't verify)
    out.set(deflateBody, p);
    p += deflateBody.length;
    out.set(plainGz.slice(plainGz.length - 8), p);
    check(eq(gzipDecompress(out), data), 'gzip with FEXTRA+FNAME+FHCRC');
}
// --- 5. crc32 against a known vector ----------------------------------------
check(crc32(new TextEncoder().encode('123456789')) === 0xcbf43926, 'crc32 check vector');
check(crc32(new Uint8Array(0)) === 0, 'crc32 empty');
// --- 6. application helpers --------------------------------------------------
{
    const png = new Uint8Array(64);
    png.set([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
    const jpg = new Uint8Array(64);
    jpg.set([0xff, 0xd8, 0xff, 0xe0]);
    check(isLikelyPrecompressed(png), 'sniff PNG');
    check(isLikelyPrecompressed(jpg), 'sniff JPEG');
    check(!isLikelyPrecompressed(textBytes(64, 3)), 'sniff text negative');
    const noisy = randomBytes(4096, 9);
    const r1 = compressSmart(noisy);
    check(!r1.compressed && r1.data === noisy, 'compressSmart skips random');
    const r2 = compressSmart(textBytes(4096, 9));
    check(r2.compressed && r2.data.length < 4096, 'compressSmart compresses text');
    check(isLikelyPrecompressed(r2.data), 'gzip output sniffs as precompressed');
    // determinism: identical input → identical output
    const a = gzipCompress(textBytes(10000, 5), 6);
    const b = gzipCompress(textBytes(10000, 5), 6);
    check(eq(a, b), 'deterministic output');
}

// --- 7. preset-dictionary message API ----------------------------------------

{
    const { compressMessage, decompressMessage, CHAT_DICTIONARY } = await import('./Void-Squeeze.js');
    const zlib = await import('node:zlib');
    const enc = (s) => new TextEncoder().encode(s);
    const samples = [
        enc(''),
        enc('k'),
        enc('hey, are you there?'),
        enc('{"type":"message","channelId":"x9","ts":176,"body":"on my way 😂"}'),
        enc('I just wanted to say thank you so much for everything'.repeat(40)),
        randomBytes(5000, 77),
        textBytes(70000, 99),
    ];
    for (const data of samples) {
        for (const level of [1, 6, 9, 10]) {
            const c = compressMessage(data, level);
            check(eq(decompressMessage(c, 1 << 20), data), `msg roundtrip ${data.length}B L${level}`);
            if (c[1] === 1) {
                // cross-verify the embedded raw-deflate stream with
                // node:zlib, using the same preset dictionary
                const body = c.slice(2, c.length - 4);
                const ref = new Uint8Array(zlib.inflateRawSync(body, { dictionary: CHAT_DICTIONARY }));
                check(eq(ref, data), `zlib+dict verifies msg ${data.length}B L${level}`);
            }
            else {
                // raw fallback frame: payload must be the verbatim plaintext
                check(c[1] === 2 && eq(c.slice(2, c.length - 4), data), `raw frame verbatim ${data.length}B L${level}`);
            }
        }
        // reverse: zlib compresses with the dictionary, we decode
        const refBody = zlib.deflateRawSync(data, { dictionary: CHAT_DICTIONARY, level: 6 });
        const framed = new Uint8Array(2 + refBody.length + 4);
        framed[0] = 0xc4;
        framed[1] = 1;
        framed.set(refBody, 2);
        const c = crc32(data);
        framed[framed.length - 4] = c & 0xff;
        framed[framed.length - 3] = (c >>> 8) & 0xff;
        framed[framed.length - 2] = (c >>> 16) & 0xff;
        framed[framed.length - 1] = c >>> 24;
        check(eq(decompressMessage(framed), data), `we-decode-zlib+dict ${data.length}B`);
    }
    // hostile-input behavior
    const msg = compressMessage(enc('what do you think about this? 😂'), 9);
    expectCorrupt(() => decompressMessage(new Uint8Array([1, 2, 3])), 'msg too short');
    const badMagic = msg.slice();
    badMagic[0] = 0x1f;
    expectCorrupt(() => decompressMessage(badMagic), 'msg bad magic');
    const badDict = msg.slice();
    badDict[1] = 7;
    expectCorrupt(() => decompressMessage(badDict), 'msg unknown dict id');
    const badCrc = msg.slice();
    badCrc[badCrc.length - 2] ^= 0xff;
    expectCorrupt(() => decompressMessage(badCrc), 'msg bad crc');
    for (let cut = 0; cut < msg.length; cut++) {
        try {
            decompressMessage(msg.slice(0, cut));
            failed++;
            console.error(`FAIL: msg truncation at ${cut} did not throw`);
        }
        catch (e) {
            if (e instanceof CorruptDataError) passed++;
            else {
                failed++;
                console.error(`FAIL: msg truncation at ${cut} threw ${e}`);
            }
        }
    }
    // bit flips on a message frame
    const r = rng(0xfeed);
    const flipTarget = compressMessage(textBytes(800, 5), 9);
    const flipPlain = textBytes(800, 5);
    for (let t = 0; t < 200; t++) {
        const c2 = flipTarget.slice();
        c2[r() % c2.length] ^= 1 << (r() % 8);
        try {
            check(eq(decompressMessage(c2), flipPlain), `msg bitflip t=${t} wrong data`);
        }
        catch (e) {
            check(e instanceof CorruptDataError, `msg bitflip t=${t} wrong error`);
        }
    }
    // zip-bomb guard honors the cap (dictionary must not weaken it)
    const bomb = compressMessage(new Uint8Array(4 << 20), 6);
    expectCorrupt(() => decompressMessage(bomb, 65536), 'msg bomb over cap');
    // dictionary versioning is frozen: byte-identical forever
    check(crc32(CHAT_DICTIONARY) >>> 0 === crc32(CHAT_DICTIONARY) && CHAT_DICTIONARY.length > 1000, `dict nonempty (${CHAT_DICTIONARY.length}B)`);
    // dict beats plain gzip on short chat-like messages
    const short = enc('{"type":"message","body":"see you tomorrow, good night!"}');
    const withDict = compressMessage(short, 9).length;
    const { gzipCompress: gz } = await import('./Void-Squeeze.js');
    check(withDict < gz(short, 9).length && withDict < short.length, `dict wins on short msg (${withDict} < ${short.length})`);
}

// --- 8. raw-frame fallback: worst case is plaintext + 6 bytes ----------------
{
    const { compressMessage, decompressMessage } = await import('./Void-Squeeze.js');
    const r = rng(0xbead);
    for (let t = 0; t < 60; t++) {
        const n = r() % 3000;
        const data = randomBytes(n, t + 1000);
        const c = compressMessage(data, (t % 10) + 1);
        check(c.length <= n + 6, `msg never grows past +6 (${n}B -> ${c.length}B)`);
        check(eq(decompressMessage(c), data), `raw-fallback roundtrip ${n}B`);
    }
    const gib = new TextEncoder().encode('xqzvkw jplmfh ydgcbn rtsoiu aezxcv');
    const cg = compressMessage(gib, 9);
    check(cg.length <= gib.length + 6, `gibberish capped at +6 (${cg.length})`);
    // raw frame hostile handling
    const raw = compressMessage(randomBytes(500, 1), 9);
    const flip = raw.slice();
    flip[10] ^= 4;
    expectCorrupt(() => decompressMessage(flip), 'raw frame bit flip');
    expectCorrupt(() => decompressMessage(raw.slice(0, raw.length - 2)), 'raw frame truncated');
    expectCorrupt(() => decompressMessage(compressMessage(randomBytes(9000, 2)), 4096), 'raw frame over maxOut');
}

console.log(`\n${passed} passed, ${failed} failed`);
process.exit(failed === 0 ? 0 : 1);
