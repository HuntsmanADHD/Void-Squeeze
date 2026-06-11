/*
 * Test suite for VoidSqueeze.java — a port of test.js.
 *
 * java.util.zip is used here ONLY as an independent reference
 * implementation to cross-verify our codec (the same role node:zlib plays
 * in test.js). Nothing in this file ships.
 *
 * Build & run:
 *   javac -encoding UTF-8 -d out VoidSqueeze.java CompressTest.java
 *   java -cp out CompressTest
 */
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.zip.GZIPInputStream;
import java.util.zip.GZIPOutputStream;

public final class CompressTest {
    static int passed = 0;
    static int failed = 0;

    static void check(boolean cond, String name) {
        if (cond) {
            passed++;
        } else {
            failed++;
            System.err.println("FAIL: " + name);
        }
    }

    static boolean eq(byte[] a, byte[] b) {
        return Arrays.equals(a, b);
    }

    // Deterministic PRNG (xorshift32) so failures are reproducible. Returns
    // the state as an unsigned 32-bit value in a long, matching the JS
    // original's `s >>> 0`.
    static final class Rng {
        int s;
        Rng(int seed) { s = seed == 0 ? 1 : seed; }
        long next() {
            int x = s;
            x ^= x << 13;
            x ^= x >>> 17;
            x ^= x << 5;
            s = x;
            return x & 0xffffffffL;
        }
    }

    static byte[] randomBytes(int n, int seed) {
        Rng r = new Rng(seed);
        byte[] b = new byte[n];
        for (int i = 0; i < n; i++)
            b[i] = (byte) (r.next() & 0xff);
        return b;
    }

    static final String[] WORDS = ("the quick brown fox jumps over lazy dog "
            + "message channel relay onion encrypt sign verify community void "
            + "chat user file image compress secure audit").split(" ");

    static byte[] textBytes(int n, int seed) {
        Rng r = new Rng(seed);
        StringBuilder s = new StringBuilder();
        while (s.length() < n) {
            s.append(WORDS[(int) (r.next() % WORDS.length)]);
            s.append(r.next() % 13 == 0 ? ".\n" : " ");
        }
        return s.substring(0, n).getBytes(StandardCharsets.UTF_8);
    }

    static byte[] patternBytes(int n) {
        byte[] b = new byte[n];
        for (int i = 0; i < n; i++)
            b[i] = (byte) ((i * 7) & 0xff);
        return b;
    }

    // --- reference implementation (java.util.zip) ---------------------------

    static byte[] gzipRef(byte[] data) throws Exception {
        ByteArrayOutputStream bo = new ByteArrayOutputStream();
        GZIPOutputStream g = new GZIPOutputStream(bo);
        g.write(data);
        g.close();
        return bo.toByteArray();
    }

    static byte[] gunzipRef(byte[] gz) throws Exception {
        GZIPInputStream g = new GZIPInputStream(new ByteArrayInputStream(gz));
        ByteArrayOutputStream bo = new ByteArrayOutputStream();
        byte[] tmp = new byte[65536];
        int k;
        while ((k = g.read(tmp)) > 0)
            bo.write(tmp, 0, k);
        return bo.toByteArray();
    }

    static byte[] inflateRawDictRef(byte[] body, byte[] dict) throws Exception {
        java.util.zip.Inflater inf = new java.util.zip.Inflater(true);
        inf.setInput(body);
        inf.setDictionary(dict);
        ByteArrayOutputStream bo = new ByteArrayOutputStream();
        byte[] tmp = new byte[65536];
        while (!inf.finished()) {
            int k = inf.inflate(tmp);
            if (k == 0) {
                if (inf.needsDictionary()) inf.setDictionary(dict);
                else if (inf.needsInput() || inf.finished()) break;
            }
            bo.write(tmp, 0, k);
        }
        inf.end();
        return bo.toByteArray();
    }

    static byte[] deflateRawDictRef(byte[] data, byte[] dict, int level) {
        java.util.zip.Deflater def = new java.util.zip.Deflater(level, true);
        def.setDictionary(dict);
        def.setInput(data);
        def.finish();
        ByteArrayOutputStream bo = new ByteArrayOutputStream();
        byte[] tmp = new byte[65536];
        while (!def.finished()) {
            int k = def.deflate(tmp);
            bo.write(tmp, 0, k);
        }
        def.end();
        return bo.toByteArray();
    }

    interface Thrower { void run() throws Exception; }

    static void expectCorrupt(Thrower fn, String name) {
        try {
            fn.run();
            failed++;
            System.err.println("FAIL (no throw): " + name);
        } catch (VoidSqueeze.CorruptDataException e) {
            passed++;
        } catch (Throwable e) {
            failed++;
            System.err.println("FAIL: " + name + " threw " + e);
        }
    }

    public static void main(String[] args) throws Exception {
        // --- 1. round-trip + cross-verification with java.util.zip ----------
        int[] sizes = { 0, 1, 2, 3, 4, 255, 256, 257, 4096, 65535, 65536, 65537, 300000 };
        int[] levels = { 1, 4, 6, 9, 10 };
        for (int size : sizes) {
            String[] kinds = { "zeros", "random", "text", "pattern" };
            byte[][] corpora = {
                new byte[size],
                randomBytes(size, size + 1),
                textBytes(size, size + 2),
                patternBytes(size),
            };
            for (int ci = 0; ci < 4; ci++) {
                byte[] data = corpora[ci];
                for (int level : levels) {
                    byte[] gz = VoidSqueeze.gzipCompress(data, level);
                    String name = kinds[ci] + "/" + size + "B/level" + level;
                    // our compress → our decompress
                    check(eq(VoidSqueeze.gzipDecompress(gz), data), "roundtrip " + name);
                    // our compress → zlib decompress (independent implementation)
                    check(eq(gunzipRef(gz), data), "zlib-verifies " + name);
                }
                // zlib compress → our decompress
                byte[] ref = gzipRef(data);
                check(eq(VoidSqueeze.gzipDecompress(ref), data),
                        "we-decode-zlib " + kinds[ci] + "/" + size + "B");
            }
        }
        // long repeats exercise max-length matches and overlapping copies
        {
            byte[] aaa = new byte[100000];
            Arrays.fill(aaa, (byte) 97);
            for (int level : levels) {
                byte[] gz = VoidSqueeze.gzipCompress(aaa, level);
                check(eq(VoidSqueeze.gzipDecompress(gz), aaa), "repeat-a level" + level);
                check(eq(gunzipRef(gz), aaa), "repeat-a zlib level" + level);
                check(gz.length < 200, "repeat-a compresses hard (" + gz.length + "B)");
            }
        }

        // --- 2. fuzz: random structured buffers, every level -----------------
        {
            Rng r = new Rng(0xc0ffee);
            for (int t = 0; t < 200; t++) {
                int size = (int) (r.next() % 100000);
                byte[] b = new byte[size];
                // mix of runs, copies, and noise — adversarial for the tokenizer
                int i = 0;
                while (i < size) {
                    int mode = (int) (r.next() % 3);
                    int n = Math.min(size - i, (int) (r.next() % 512) + 1);
                    if (mode == 0) {
                        byte v = (byte) (r.next() & 0xff);
                        Arrays.fill(b, i, i + n, v);
                    } else if (mode == 1 && i > 0) {
                        int back = (int) (r.next() % i) + 1;
                        for (int k = 0; k < n; k++)
                            b[i + k] = b[i - back + (k % back)];
                    } else {
                        for (int k = 0; k < n; k++)
                            b[i + k] = (byte) (r.next() & 0xff);
                    }
                    i += n;
                }
                int level = (t % 9) + 1;
                byte[] gz = VoidSqueeze.gzipCompress(b, level);
                if (!eq(VoidSqueeze.gzipDecompress(gz), b) || !eq(gunzipRef(gz), b)) {
                    failed++;
                    System.err.println("FAIL: fuzz t=" + t + " size=" + size + " level=" + level);
                } else {
                    passed++;
                }
            }
        }

        // --- 3. hostile input: corruption, truncation, bombs -----------------
        {
            byte[] data = textBytes(5000, 42);
            byte[] gz = VoidSqueeze.gzipCompress(data, 6);
            Rng r = new Rng(0xdead);
            // bit flips: must either throw or still decode to the exact
            // original (flips in ignored header fields like MTIME are
            // legitimately inert).
            for (int t = 0; t < 300; t++) {
                byte[] c = gz.clone();
                c[(int) (r.next() % c.length)] ^= 1 << (int) (r.next() % 8);
                try {
                    byte[] out = VoidSqueeze.gzipDecompress(c);
                    check(eq(out, data), "bitflip t=" + t + " silently produced WRONG data");
                } catch (VoidSqueeze.CorruptDataException e) {
                    passed++;
                } catch (Throwable e) {
                    failed++;
                    System.err.println("FAIL: bitflip t=" + t + " wrong error type: " + e);
                }
            }
            // truncation at every length: must always throw, never hang or crash
            for (int cut = 0; cut < gz.length; cut++) {
                try {
                    VoidSqueeze.gzipDecompress(Arrays.copyOf(gz, cut));
                    failed++;
                    System.err.println("FAIL: truncation at " + cut + " did not throw");
                } catch (VoidSqueeze.CorruptDataException e) {
                    passed++;
                } catch (Throwable e) {
                    failed++;
                    System.err.println("FAIL: truncation at " + cut + " threw " + e);
                }
            }
            // trailing garbage
            byte[] padded = Arrays.copyOf(gz, gz.length + 4);
            expectCorrupt(() -> VoidSqueeze.gzipDecompress(padded), "trailing garbage");
            // wrong magic
            byte[] bad = gz.clone();
            bad[0] = 0;
            expectCorrupt(() -> VoidSqueeze.gzipDecompress(bad), "bad magic");
            // zip-bomb guard: 20 MiB of zeros compresses tiny but must refuse
            // to inflate past the cap
            byte[] bomb = VoidSqueeze.gzipCompress(new byte[20 * 1024 * 1024], 6);
            check(bomb.length < 30000, "bomb is small on wire (" + bomb.length + "B)");
            expectCorrupt(() -> VoidSqueeze.gzipDecompress(bomb, 1024 * 1024),
                    "zip bomb over maxOutputBytes");
        }

        // --- 4. gzip header features from other tools ------------------------
        {
            // hand-build a gzip stream with FNAME + FEXTRA + FHCRC set, body
            // from zlib, to prove we parse optional header fields other tools
            // emit.
            byte[] data = textBytes(2000, 7);
            byte[] plainGz = gzipRef(data);
            byte[] deflateBody = Arrays.copyOfRange(plainGz, 10, plainGz.length - 8);
            byte[] name = "photo.bin\0".getBytes(StandardCharsets.UTF_8);
            byte[] extra = { 4, 0, 1, 2, 3, 4 }; // XLEN=4 + 4 bytes
            byte[] head = { 0x1f, (byte) 0x8b, 8, 2 | 4 | 8, 0, 0, 0, 0, 0, (byte) 0xff };
            byte[] out = new byte[head.length + extra.length + name.length + 2
                    + deflateBody.length + 8];
            int p = 0;
            System.arraycopy(head, 0, out, p, head.length);
            p += head.length;
            System.arraycopy(extra, 0, out, p, extra.length);
            p += extra.length;
            System.arraycopy(name, 0, out, p, name.length);
            p += name.length;
            out[p++] = 0;
            out[p++] = 0; // FHCRC (we skip, don't verify)
            System.arraycopy(deflateBody, 0, out, p, deflateBody.length);
            p += deflateBody.length;
            System.arraycopy(plainGz, plainGz.length - 8, out, p, 8);
            check(eq(VoidSqueeze.gzipDecompress(out), data), "gzip with FEXTRA+FNAME+FHCRC");
        }

        // --- 5. crc32 against a known vector ---------------------------------
        check(VoidSqueeze.crc32("123456789".getBytes(StandardCharsets.UTF_8)) == 0xcbf43926,
                "crc32 check vector");
        check(VoidSqueeze.crc32(new byte[0]) == 0, "crc32 empty");

        // --- 6. application helpers -------------------------------------------
        {
            byte[] png = new byte[64];
            byte[] pngMagic = { (byte) 0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a };
            System.arraycopy(pngMagic, 0, png, 0, pngMagic.length);
            byte[] jpg = new byte[64];
            byte[] jpgMagic = { (byte) 0xff, (byte) 0xd8, (byte) 0xff, (byte) 0xe0 };
            System.arraycopy(jpgMagic, 0, jpg, 0, jpgMagic.length);
            check(VoidSqueeze.isLikelyPrecompressed(png), "sniff PNG");
            check(VoidSqueeze.isLikelyPrecompressed(jpg), "sniff JPEG");
            check(!VoidSqueeze.isLikelyPrecompressed(textBytes(64, 3)), "sniff text negative");
            byte[] noisy = randomBytes(4096, 9);
            VoidSqueeze.SmartResult r1 = VoidSqueeze.compressSmart(noisy);
            check(!r1.compressed && r1.data == noisy, "compressSmart skips random");
            VoidSqueeze.SmartResult r2 = VoidSqueeze.compressSmart(textBytes(4096, 9));
            check(r2.compressed && r2.data.length < 4096, "compressSmart compresses text");
            check(VoidSqueeze.isLikelyPrecompressed(r2.data), "gzip output sniffs as precompressed");
            // determinism: identical input → identical output
            byte[] a = VoidSqueeze.gzipCompress(textBytes(10000, 5), 6);
            byte[] b = VoidSqueeze.gzipCompress(textBytes(10000, 5), 6);
            check(eq(a, b), "deterministic output");
        }

        // --- 7. preset-dictionary message API ---------------------------------
        {
            byte[] dict = VoidSqueeze.chatDictionary();
            // dictionary versioning is frozen: byte-identical to Void-Squeeze.js
            // (values pinned from the JS artifact, not recomputed here)
            check(dict.length == 2393, "dict length matches JS (" + dict.length + "B)");
            check(VoidSqueeze.crc32(dict) == 0x3067ED03, "dict crc32 matches JS");

            byte[][] samples = {
                utf8(""),
                utf8("k"),
                utf8("hey, are you there?"),
                utf8("{\"type\":\"message\",\"channelId\":\"x9\",\"ts\":176,\"body\":\"on my way 😂\"}"),
                utf8(repeat("I just wanted to say thank you so much for everything", 40)),
                randomBytes(5000, 77),
                textBytes(70000, 99),
            };
            int[] msgLevels = { 1, 6, 9, 10 };
            for (byte[] data : samples) {
                for (int level : msgLevels) {
                    byte[] c = VoidSqueeze.compressMessage(data, level);
                    check(eq(VoidSqueeze.decompressMessage(c, 1 << 20), data),
                            "msg roundtrip " + data.length + "B L" + level);
                    if ((c[1] & 0xff) == 1) {
                        // cross-verify the embedded raw-deflate stream with
                        // java.util.zip, using the same preset dictionary
                        byte[] body = Arrays.copyOfRange(c, 2, c.length - 4);
                        byte[] ref = inflateRawDictRef(body, dict);
                        check(eq(ref, data), "zlib+dict verifies msg " + data.length + "B L" + level);
                    } else {
                        // raw fallback frame: payload must be the verbatim plaintext
                        check((c[1] & 0xff) == 2 && eq(Arrays.copyOfRange(c, 2, c.length - 4), data),
                                "raw frame verbatim " + data.length + "B L" + level);
                    }
                }
                // reverse: zlib compresses with the dictionary, we decode
                byte[] refBody = deflateRawDictRef(data, dict, 6);
                byte[] framed = new byte[2 + refBody.length + 4];
                framed[0] = (byte) 0xc4;
                framed[1] = 1;
                System.arraycopy(refBody, 0, framed, 2, refBody.length);
                int c = VoidSqueeze.crc32(data);
                framed[framed.length - 4] = (byte) c;
                framed[framed.length - 3] = (byte) (c >>> 8);
                framed[framed.length - 2] = (byte) (c >>> 16);
                framed[framed.length - 1] = (byte) (c >>> 24);
                check(eq(VoidSqueeze.decompressMessage(framed), data),
                        "we-decode-zlib+dict " + data.length + "B");
            }
            // hostile-input behavior
            byte[] msg = VoidSqueeze.compressMessage(utf8("what do you think about this? 😂"), 9);
            expectCorrupt(() -> VoidSqueeze.decompressMessage(new byte[] { 1, 2, 3 }), "msg too short");
            byte[] badMagic = msg.clone();
            badMagic[0] = 0x1f;
            expectCorrupt(() -> VoidSqueeze.decompressMessage(badMagic), "msg bad magic");
            byte[] badDict = msg.clone();
            badDict[1] = 7;
            expectCorrupt(() -> VoidSqueeze.decompressMessage(badDict), "msg unknown dict id");
            byte[] badCrc = msg.clone();
            badCrc[badCrc.length - 2] ^= 0xff;
            expectCorrupt(() -> VoidSqueeze.decompressMessage(badCrc), "msg bad crc");
            for (int cut = 0; cut < msg.length; cut++) {
                try {
                    VoidSqueeze.decompressMessage(Arrays.copyOf(msg, cut));
                    failed++;
                    System.err.println("FAIL: msg truncation at " + cut + " did not throw");
                } catch (VoidSqueeze.CorruptDataException e) {
                    passed++;
                } catch (Throwable e) {
                    failed++;
                    System.err.println("FAIL: msg truncation at " + cut + " threw " + e);
                }
            }
            // bit flips on a message frame
            Rng r = new Rng(0xfeed);
            byte[] flipTarget = VoidSqueeze.compressMessage(textBytes(800, 5), 9);
            byte[] flipPlain = textBytes(800, 5);
            for (int t = 0; t < 200; t++) {
                byte[] c2 = flipTarget.clone();
                c2[(int) (r.next() % c2.length)] ^= 1 << (int) (r.next() % 8);
                try {
                    check(eq(VoidSqueeze.decompressMessage(c2), flipPlain),
                            "msg bitflip t=" + t + " wrong data");
                } catch (VoidSqueeze.CorruptDataException e) {
                    passed++;
                } catch (Throwable e) {
                    failed++;
                    System.err.println("FAIL: msg bitflip t=" + t + " wrong error: " + e);
                }
            }
            // zip-bomb guard honors the cap (dictionary must not weaken it)
            byte[] bomb = VoidSqueeze.compressMessage(new byte[4 << 20], 6);
            expectCorrupt(() -> VoidSqueeze.decompressMessage(bomb, 65536), "msg bomb over cap");
            // dict beats plain gzip on short chat-like messages
            byte[] shortMsg = utf8("{\"type\":\"message\",\"body\":\"see you tomorrow, good night!\"}");
            int withDict = VoidSqueeze.compressMessage(shortMsg, 9).length;
            check(withDict < VoidSqueeze.gzipCompress(shortMsg, 9).length && withDict < shortMsg.length,
                    "dict wins on short msg (" + withDict + " < " + shortMsg.length + ")");
        }

        // --- 8. raw-frame fallback: worst case is plaintext + 6 bytes ---------
        {
            Rng r = new Rng(0xbead);
            for (int t = 0; t < 60; t++) {
                int n = (int) (r.next() % 3000);
                byte[] data = randomBytes(n, t + 1000);
                byte[] c = VoidSqueeze.compressMessage(data, (t % 10) + 1);
                check(c.length <= n + 6, "msg never grows past +6 (" + n + "B -> " + c.length + "B)");
                check(eq(VoidSqueeze.decompressMessage(c), data), "raw-fallback roundtrip " + n + "B");
            }
            byte[] gib = utf8("xqzvkw jplmfh ydgcbn rtsoiu aezxcv");
            byte[] cg = VoidSqueeze.compressMessage(gib, 9);
            check(cg.length <= gib.length + 6, "gibberish capped at +6 (" + cg.length + ")");
            // raw frame hostile handling
            byte[] raw = VoidSqueeze.compressMessage(randomBytes(500, 1), 9);
            byte[] flip = raw.clone();
            flip[10] ^= 4;
            expectCorrupt(() -> VoidSqueeze.decompressMessage(flip), "raw frame bit flip");
            expectCorrupt(() -> VoidSqueeze.decompressMessage(Arrays.copyOf(raw, raw.length - 2)),
                    "raw frame truncated");
            expectCorrupt(() -> VoidSqueeze.decompressMessage(
                    VoidSqueeze.compressMessage(randomBytes(9000, 2)), 4096),
                    "raw frame over maxOut");
        }

        System.out.println("\n" + passed + " passed, " + failed + " failed");
        System.exit(failed == 0 ? 0 : 1);
    }

    static byte[] utf8(String s) {
        return s.getBytes(StandardCharsets.UTF_8);
    }

    static String repeat(String s, int n) {
        StringBuilder b = new StringBuilder();
        for (int i = 0; i < n; i++)
            b.append(s);
        return b.toString();
    }
}
