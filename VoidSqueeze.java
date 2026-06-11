/*
 * VoidSqueeze.java — zero-dependency, single-file DEFLATE/gzip codec in pure Java.
 *
 * A faithful port of Void-Squeeze.js (the Void Chat compression module). Every
 * byte of compression logic lives in this one file. No third-party jars, no
 * native code, no java.util.zip — only java.base language built-ins
 * (java.lang, java.util.Arrays, java.nio.charset). The entire codec is
 * auditable source compiled by your own javac. java.util.zip appears ONLY
 * in the test suite, as an independent reference implementation to
 * cross-verify this codec, exactly as the JS original uses node:zlib.
 *
 * Wire format is standard gzip (RFC 1952) wrapping DEFLATE (RFC 1951), plus
 * the Void Chat message frame (0xC4 magic + dictionary id + raw DEFLATE +
 * CRC32). Output is wire-compatible with Void-Squeeze.js: same input, same
 * level, same bytes.
 *
 * Security properties (this module assumes hostile input on decompress):
 *  - gzipDecompress/decompressMessage enforce maxOutputBytes — a malicious
 *    peer cannot zip-bomb the client into OOM.
 *  - All header fields, Huffman trees, and back-references are validated;
 *    corrupt input throws CorruptDataException, never reads out of bounds,
 *    never loops forever.
 *  - CRC32 + length verified after inflate; trailing garbage rejected.
 *
 * Thread-safety: unlike the JS original (single-threaded by language), this
 * port keeps its reusable compressor scratch state in a ThreadLocal, so all
 * public methods are safe to call concurrently from multiple threads.
 */
import java.lang.invoke.MethodHandles;
import java.lang.invoke.VarHandle;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;

public final class VoidSqueeze {
    private VoidSqueeze() {}

    // -----------------------------------------------------------------------
    // Little-endian multi-byte loads/stores via VarHandle (java.base, JDK 9+).
    // These compile to single machine loads/stores on x86/ARM — the Java
    // equivalent of tricks the JS original's typed arrays couldn't express.
    // Pure mechanics: they change how bytes are read, never what the codec
    // decides, so output stays byte-identical to Void-Squeeze.js.
    // -----------------------------------------------------------------------
    private static final VarHandle LE_INT =
            MethodHandles.byteArrayViewVarHandle(int[].class, ByteOrder.LITTLE_ENDIAN);
    private static final VarHandle LE_LONG =
            MethodHandles.byteArrayViewVarHandle(long[].class, ByteOrder.LITTLE_ENDIAN);

    private static int getIntLE(byte[] b, int i) {
        return (int) LE_INT.get(b, i);
    }

    private static long getLongLE(byte[] b, int i) {
        return (long) LE_LONG.get(b, i);
    }

    private static void putIntLE(byte[] b, int i, int v) {
        LE_INT.set(b, i, v);
    }

    // -----------------------------------------------------------------------
    // Errors
    // -----------------------------------------------------------------------
    public static final class CorruptDataException extends RuntimeException {
        public CorruptDataException(String message) { super(message); }
    }

    private static CorruptDataException corrupt(String message) {
        return new CorruptDataException(message);
    }

    // -----------------------------------------------------------------------
    // CRC-32 (IEEE 802.3, reflected, poly 0xEDB88320) — the gzip checksum.
    // -----------------------------------------------------------------------
    // Slicing-by-8: tables[k][b] = CRC of byte b followed by k zero bytes,
    // letting the main loop fold 8 input bytes per iteration. Table 0 is the
    // classic byte-at-a-time table (used for the tail and to derive the rest).
    private static final int[] CRC_TABLES = buildCrcTables();

    private static int[] buildCrcTables() {
        int[] t = new int[256 * 8];
        for (int n = 0; n < 256; n++) {
            int c = n;
            for (int k = 0; k < 8; k++)
                c = (c & 1) != 0 ? (c >>> 1) ^ 0xedb88320 : c >>> 1;
            t[n] = c;
        }
        for (int n = 0; n < 256; n++) {
            int c = t[n];
            for (int k = 1; k < 8; k++) {
                c = (c >>> 8) ^ t[c & 0xff];
                t[k * 256 + n] = c;
            }
        }
        return t;
    }

    /**
     * CRC of the whole array. Returned as a Java int holding the 32-bit CRC
     * bit pattern; compare with == (the JS original returns it unsigned, but
     * the bits are identical).
     */
    public static int crc32(byte[] data) {
        final int[] T = CRC_TABLES;
        final int n = data.length;
        int c = -1;
        int i = 0;
        final int end8 = n & ~7;
        for (; i < end8; i += 8) {
            long v = getLongLE(data, i);
            c ^= (int) v;
            int hi = (int) (v >>> 32);
            c = T[1792 + (c & 0xff)]
                    ^ T[1536 + ((c >>> 8) & 0xff)]
                    ^ T[1280 + ((c >>> 16) & 0xff)]
                    ^ T[1024 + (c >>> 24)]
                    ^ T[768 + (hi & 0xff)]
                    ^ T[512 + ((hi >>> 8) & 0xff)]
                    ^ T[256 + ((hi >>> 16) & 0xff)]
                    ^ T[hi >>> 24];
        }
        for (; i < n; i++) {
            c = T[(c ^ data[i]) & 0xff] ^ (c >>> 8);
        }
        return c ^ -1;
    }

    // -----------------------------------------------------------------------
    // DEFLATE constant tables (RFC 1951 §3.2.5)
    // -----------------------------------------------------------------------
    private static final int MIN_MATCH = 3;
    private static final int MAX_MATCH = 258;
    private static final int WINDOW = 32768;
    private static final int WMASK = WINDOW - 1;

    // Length codes 257..285 → base length and extra bits.
    private static final int[] LEN_BASE = {
        3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51,
        59, 67, 83, 99, 115, 131, 163, 195, 227, 258,
    };
    private static final int[] LEN_EXTRA = {
        0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4,
        4, 5, 5, 5, 5, 0,
    };
    // Distance codes 0..29 → base distance and extra bits.
    private static final int[] DIST_BASE = {
        1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385,
        513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385,
        24577,
    };
    private static final int[] DIST_EXTRA = {
        0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10,
        10, 11, 11, 12, 12, 13, 13,
    };

    // match length (3..258) → length code index (0..28), via [len - 3].
    private static final int[] LEN_TO_CODE = new int[256];
    static {
        for (int c = 0; c < 28; c++) {
            for (int l = LEN_BASE[c]; l < LEN_BASE[c + 1]; l++)
                LEN_TO_CODE[l - 3] = c;
        }
        LEN_TO_CODE[258 - 3] = 28; // length 258 has its own dedicated code
    }

    // Multiplicative hashes (Knuth/Fibonacci). Two widths, libdeflate-style:
    // the chain table hashes 4 bytes (selective — candidates share a 4-byte
    // prefix, so chain budgets are spent on good candidates), while a
    // single-entry 3-byte table catches length-3 matches with one probe.
    private static int hash3At(byte[] d, int i) {
        return (((d[i] & 0xff) | (d[i + 1] & 0xff) << 8 | (d[i + 2] & 0xff) << 16)
                * 0x9e3779b1) >>> (32 - HASH_BITS);
    }

    private static int hash4At(byte[] d, int i) {
        // every call site guarantees i + 4 <= d.length
        return (getIntLE(d, i) * 0x9e3779b1) >>> (32 - HASH4_BITS);
    }

    /**
     * Length of the common prefix of d[p..] and d[q..], capped at max.
     * Compares 8 bytes per step via XOR; the first differing byte falls out
     * of Long.numberOfTrailingZeros (little-endian load = low byte first).
     * Typical LZ77 matches are short, where this beats Arrays.mismatch's
     * setup cost. Overlapping ranges are fine: it is a pure element-wise
     * comparison of current contents, exactly like the JS original's loop.
     * Bounds: callers guarantee q + max <= d.length and p < q.
     */
    private static int matchLen(byte[] d, int p, int q, int max) {
        int l = 0;
        while (l + 8 <= max) {
            long x = getLongLE(d, p + l) ^ getLongLE(d, q + l);
            if (x != 0)
                return l + (Long.numberOfTrailingZeros(x) >> 3);
            l += 8;
        }
        while (l < max && d[p + l] == d[q + l])
            l++;
        return l;
    }

    // distance (1..32768) → distance code index (0..29).
    private static int distToCode(int d) {
        if (d <= 4)
            return d - 1;
        int bits = 31 - Integer.numberOfLeadingZeros(d - 1);
        return (bits << 1) + (((d - 1) >>> (bits - 1)) & 1);
    }

    // Order in which code-length-code lengths appear in a dynamic header.
    private static final int[] CL_ORDER = {
        16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
    };

    // Fixed (static) Huffman code lengths, RFC 1951 §3.2.6.
    private static final int[] STATIC_LLENS = new int[288];
    private static final int[] STATIC_DLENS = new int[30];
    static {
        Arrays.fill(STATIC_LLENS, 0, 144, 8);
        Arrays.fill(STATIC_LLENS, 144, 256, 9);
        Arrays.fill(STATIC_LLENS, 256, 280, 7);
        Arrays.fill(STATIC_LLENS, 280, 288, 8);
        Arrays.fill(STATIC_DLENS, 5);
    }

    // -----------------------------------------------------------------------
    // Bit I/O. DEFLATE packs bits LSB-first; Huffman codes are written with
    // their bits reversed (most-significant code bit arrives first).
    // -----------------------------------------------------------------------
    private static int reverseBits(int v, int n) {
        int r = 0;
        for (int i = 0; i < n; i++) {
            r = (r << 1) | (v & 1);
            v >>>= 1;
        }
        return r;
    }

    private static final class BitWriter {
        final Scratch scratch; // owns the reused output buffer
        byte[] buf;
        int len = 0;
        // 64-bit accumulator (vs the JS original's int): bits are flushed
        // four bytes at a time with a single store. Invariant: bitCnt < 32
        // between calls, so v << bitCnt never exceeds 47 bits for v up to
        // 16 bits (the widest value any call site writes). The emitted byte
        // stream is identical to the JS original's — only the flush
        // granularity differs.
        long bitBuf = 0;
        int bitCnt = 0;

        BitWriter(Scratch s) {
            scratch = s;
            buf = s.wbuf;
        }

        void ensure(int extra) {
            if (len + extra <= buf.length)
                return;
            int cap = buf.length * 2;
            while (cap < len + extra)
                cap *= 2;
            buf = Arrays.copyOf(buf, cap);
            scratch.wbuf = buf; // keep the grown buffer for future calls
        }

        void writeBits(int v, int n) {
            bitBuf |= (v & 0xffffffffL) << bitCnt;
            bitCnt += n;
            if (bitCnt >= 32) {
                ensure(4);
                putIntLE(buf, len, (int) bitBuf);
                len += 4;
                bitBuf >>>= 32;
                bitCnt -= 32;
            }
        }

        void alignToByte() {
            while (bitCnt >= 8) {
                ensure(1);
                buf[len++] = (byte) bitBuf;
                bitBuf >>>= 8;
                bitCnt -= 8;
            }
            if (bitCnt > 0) {
                ensure(1);
                buf[len++] = (byte) bitBuf;
                bitBuf = 0;
                bitCnt = 0;
            }
        }

        // Byte-aligned writes only (stored blocks, gzip header/trailer).
        void writeByte(int b) {
            ensure(1);
            buf[len++] = (byte) b;
        }

        void writeBytes(byte[] src, int off, int n) {
            ensure(n);
            System.arraycopy(src, off, buf, len, n);
            len += n;
        }

        byte[] finish() {
            alignToByte();
            return Arrays.copyOf(buf, len);
        }
    }

    private static final class BitReader {
        // Fields are non-private so Inflater's hot loop can hoist them into
        // locals (and write them back) — the single biggest inflate speedup.
        final byte[] buf;
        int pos;
        final int end;
        // Invariant: bitBuf holds bitCnt valid bits (LSB-first); bits above
        // bitCnt are zero. bitCnt <= 31.
        int bitBuf = 0;
        int bitCnt = 0;

        BitReader(byte[] buf, int off, int end) {
            this.buf = buf;
            this.pos = off;
            this.end = end;
        }

        void refill() {
            while (bitCnt <= 23 && pos < end) {
                bitBuf |= (buf[pos++] & 0xff) << bitCnt;
                bitCnt += 8;
            }
        }

        int readBits(int n) {
            if (bitCnt < n) {
                refill();
                if (bitCnt < n)
                    throw corrupt("unexpected end of compressed data");
            }
            int v = bitBuf & ((1 << n) - 1);
            bitBuf >>>= n;
            bitCnt -= n;
            return v;
        }

        void alignToByte() {
            int drop = bitCnt & 7;
            bitBuf >>>= drop;
            bitCnt -= drop;
        }

        /** Bulk byte copy; caller must be byte-aligned (stored blocks). */
        void readBytes(byte[] dst, int off, int n) {
            int k = 0;
            while (bitCnt >= 8 && k < n) {
                dst[off + k++] = (byte) bitBuf;
                bitBuf >>>= 8;
                bitCnt -= 8;
            }
            int rest = n - k;
            if (rest > 0) {
                if (end - pos < rest)
                    throw corrupt("unexpected end of compressed data");
                System.arraycopy(buf, pos, dst, off + k, rest);
                pos += rest;
            }
        }

        long bitsRemaining() {
            return bitCnt + 8L * (end - pos);
        }

        /** Decode one Huffman symbol (canonical decode, fast-table assisted). */
        int decodeSym(HuffDecoder d) {
            refill();
            int e = d.fast[bitBuf & FAST_MASK];
            if (e <= 0)
                e = decodeSlowWalk(d, bitBuf);
            int l = e & 0xf;
            if (l > bitCnt)
                throw corrupt("unexpected end of compressed data");
            bitBuf >>>= l;
            bitCnt -= l;
            return e >>> 4;
        }
    }

    /**
     * Canonical bit-at-a-time decode for codes the 9-bit fast table misses.
     * Pure function of (tree, peeked bits): returns (symbol << 4) | length;
     * the caller verifies length against the bits actually available.
     */
    private static int decodeSlowWalk(HuffDecoder d, int v) {
        int code = 0;
        int first = 0;
        int index = 0;
        for (int len = 1; len <= 15; len++) {
            code |= (v >>> (len - 1)) & 1;
            int count = d.counts[len];
            if (code - first < count) {
                return (d.symbols[index + (code - first)] << 4) | len;
            }
            index += count;
            first = (first + count) << 1;
            code <<= 1;
        }
        throw corrupt("invalid Huffman code");
    }

    // -----------------------------------------------------------------------
    // Canonical Huffman: building code lengths from frequencies (encoder) and
    // decode tables from code lengths (decoder).
    // -----------------------------------------------------------------------
    /**
     * Plain Huffman over an array-backed min-heap, then depth extraction.
     * Returns code length per symbol (0 = unused). Lengths are limited to
     * maxLen by halving frequencies and retrying — converges because with
     * all frequencies equal the tree depth is ceil(log2(n)) <= 9 < maxLen.
     */
    private static int[] buildCodeLengths(int[] freq, int n, int maxLen) {
        int[] f = Arrays.copyOf(freq, n);
        for (;;) {
            int[] lens = huffmanLengths(f, n);
            int max = 0;
            for (int i = 0; i < n; i++)
                if (lens[i] > max)
                    max = lens[i];
            if (max <= maxLen)
                return lens;
            for (int i = 0; i < n; i++)
                if (f[i] != 0)
                    f[i] = (f[i] >> 1) | 1;
        }
    }

    // Heap entries pack (frequency, nodeIndex) into one long; index in the
    // low bits keeps ties deterministic (and identical to the JS original,
    // which packs the same way into a float64-safe number).
    private static final int PACK = 1024; // > 2*288 node indices

    private static void heapPush(long[] heap, int size, long key) {
        heap[size] = key;
        int i = size;
        while (i > 0) {
            int p = (i - 1) >> 1;
            if (heap[p] <= heap[i])
                break;
            long t = heap[p];
            heap[p] = heap[i];
            heap[i] = t;
            i = p;
        }
    }

    private static long heapPop(long[] heap, int size) {
        long top = heap[0];
        long last = heap[size - 1];
        int sz = size - 1;
        if (sz > 0) {
            heap[0] = last;
            int i = 0;
            for (;;) {
                int l = 2 * i + 1;
                int r = l + 1;
                int m = i;
                if (l < sz && heap[l] < heap[m])
                    m = l;
                if (r < sz && heap[r] < heap[m])
                    m = r;
                if (m == i)
                    break;
                long t = heap[m];
                heap[m] = heap[i];
                heap[i] = t;
                i = m;
            }
        }
        return top;
    }

    private static int[] huffmanLengths(int[] f, int n) {
        int[] lens = new int[n];
        long[] heap = new long[2 * n];
        int hn = 0;
        int[] parent = new int[2 * n];
        Arrays.fill(parent, -1);
        int leaves = 0;
        int lastLeaf = -1;
        for (int i = 0; i < n; i++) {
            if (f[i] > 0) {
                leaves++;
                lastLeaf = i;
                heapPush(heap, hn++, (long) f[i] * PACK + i);
            }
        }
        if (leaves == 0)
            return lens;
        if (leaves == 1) {
            lens[lastLeaf] = 1; // a lone symbol still needs one bit on the wire
            return lens;
        }
        int next = n;
        while (hn > 1) {
            long a = heapPop(heap, hn--);
            long b = heapPop(heap, hn--);
            long fa = a / PACK;
            long fb = b / PACK;
            parent[(int) (a % PACK)] = next;
            parent[(int) (b % PACK)] = next;
            heapPush(heap, hn++, (fa + fb) * PACK + next);
            next++;
        }
        for (int i = 0; i < n; i++) {
            if (f[i] <= 0)
                continue;
            int d = 0;
            int p = parent[i];
            while (p != -1) {
                d++;
                p = parent[p];
            }
            lens[i] = d;
        }
        return lens;
    }

    /**
     * Code lengths → canonical codes, pre-reversed for LSB-first writing.
     * Canonical rule (RFC 1951 §3.2.2): shorter codes first, ties broken by
     * symbol order — both encoder and decoder derive identical codes.
     */
    private static int[] lengthsToWriteCodes(int[] lens, int n) {
        int[] counts = new int[16];
        for (int i = 0; i < n; i++)
            counts[lens[i]]++;
        counts[0] = 0;
        int[] nextCode = new int[16];
        int code = 0;
        for (int len = 1; len <= 15; len++) {
            code = (code + counts[len - 1]) << 1;
            nextCode[len] = code;
        }
        int[] codes = new int[n];
        for (int sym = 0; sym < n; sym++) {
            int l = lens[sym];
            if (l != 0)
                codes[sym] = reverseBits(nextCode[l]++, l);
        }
        return codes;
    }

    // Fast decode table width: codes up to this many bits resolve in one
    // indexed lookup; longer codes (rare) fall back to the canonical walk.
    private static final int FAST_BITS = 9;
    private static final int FAST_SIZE = 1 << FAST_BITS;
    private static final int FAST_MASK = FAST_SIZE - 1;

    // Fast-table entry layouts (one int per table slot, 0 = miss):
    //
    // MODE_GENERIC (code-length tree): (symbol << 4) | codeLen
    // MODE_LITLEN (libdeflate-style packed — the decode loop reads everything
    // it needs from the entry, no further table lookups or range checks):
    //   bits 0-3  codeLen, bits 4-5 kind (1=literal, 2=length, 3=end-of-block)
    //   literal: bits 8-15 = byte value
    //   length:  bits 8-16 = base length (3..258), bits 17-19 = extra bit count
    // MODE_DIST:
    //   bits 0-3 codeLen, bits 8-22 = base distance (1..24577),
    //   bits 23-26 = extra bit count (0..13)
    // Invalid symbols (286/287 literal, 30/31 distance) are left as misses and
    // rejected by the cold path.
    private static final int MODE_GENERIC = 0;
    private static final int MODE_LITLEN = 1;
    private static final int MODE_DIST = 2;
    private static final int KIND_LITERAL = 1 << 4;
    private static final int KIND_LENGTH = 2 << 4;
    private static final int KIND_EOB = 3 << 4;

    private static final class HuffDecoder {
        /** counts[len] = number of codes of that bit length */
        final int[] counts = new int[16];
        /** symbols sorted by (code length, symbol) — canonical order */
        final int[] symbols;
        /**
         * One-level fast table over the next 9 bits (layout per mode, above).
         * Covers every symbol of the fixed trees and the vast majority of
         * dynamic-tree hits; longer codes fall back to the canonical walk.
         */
        final int[] fast = new int[FAST_SIZE];

        HuffDecoder(int[] lens, int off, int n, int mode) {
            for (int i = 0; i < n; i++)
                counts[lens[off + i]]++;
            counts[0] = 0;
            // Reject over-subscribed trees (more codes than the prefix space
            // has room for) — required for memory safety of the decode walk.
            int left = 1;
            int total = 0;
            for (int len = 1; len <= 15; len++) {
                left <<= 1;
                left -= counts[len];
                if (left < 0)
                    throw corrupt("over-subscribed Huffman tree");
                total += counts[len];
            }
            // Incomplete trees are tolerated here; using a missing code is
            // caught at decode time. (DEFLATE explicitly allows the one-code
            // distance tree, which is incomplete by definition.)
            int[] offs = new int[17];
            for (int len = 1; len <= 15; len++)
                offs[len + 1] = offs[len] + counts[len];
            symbols = new int[total];
            int[] fill = Arrays.copyOf(offs, 16);
            int[] nextCode = new int[16];
            int code = 0;
            for (int len = 1; len <= 15; len++) {
                code = (code + counts[len - 1]) << 1;
                nextCode[len] = code;
            }
            for (int sym = 0; sym < n; sym++) {
                int l = lens[off + sym];
                if (l == 0)
                    continue;
                symbols[fill[l]++] = sym;
                int c = nextCode[l]++;
                if (l <= FAST_BITS) {
                    int entry = packEntry(mode, sym, l);
                    if (entry != 0) {
                        for (int j = reverseBits(c, l); j < FAST_SIZE; j += 1 << l) {
                            fast[j] = entry;
                        }
                    }
                }
            }
        }
    }

    private static int packEntry(int mode, int sym, int l) {
        if (mode == MODE_GENERIC)
            return (sym << 4) | l;
        if (mode == MODE_LITLEN) {
            if (sym < 256)
                return l | KIND_LITERAL | (sym << 8);
            if (sym == 256)
                return l | KIND_EOB;
            if (sym <= 285) {
                int lc = sym - 257;
                return l | KIND_LENGTH | (LEN_BASE[lc] << 8) | (LEN_EXTRA[lc] << 17);
            }
            return 0; // 286/287: invalid, stays a miss
        }
        if (sym <= 29)
            return l | (DIST_BASE[sym] << 8) | (DIST_EXTRA[sym] << 23);
        return 0; // 30/31: invalid, stays a miss
    }

    /**
     * Cold path shared by the inflate hot loop: canonical walk for codes the
     * fast table misses (longer than FAST_BITS or invalid), returned in the
     * same packed-entry format so the hot loop continues uniformly. Validates
     * symbol range and that the code fits in the bits actually available.
     */
    private static int coldEntry(HuffDecoder d, int mode, int bitBuf, int bitCnt) {
        int w = decodeSlowWalk(d, bitBuf);
        int l = w & 0xf;
        if (l > bitCnt)
            throw corrupt("unexpected end of compressed data");
        int sym = w >>> 4;
        int e = packEntry(mode, sym, l);
        if (e == 0)
            throw corrupt(mode == MODE_DIST ? "invalid distance symbol"
                    : "invalid length symbol");
        return e;
    }

    // Fixed-tree decoders, built once. The fixed distance tree has 32 codes;
    // symbols 30/31 are invalid if they ever appear (checked at use site).
    private static final HuffDecoder FIXED_LIT =
            new HuffDecoder(STATIC_LLENS, 0, 288, MODE_LITLEN);
    private static final HuffDecoder FIXED_DIST = buildFixedDist();

    private static HuffDecoder buildFixedDist() {
        int[] d = new int[32];
        Arrays.fill(d, 5);
        return new HuffDecoder(d, 0, 32, MODE_DIST);
    }

    // Fixed-tree encoder codes, built once.
    private static final int[] STATIC_LCODES = lengthsToWriteCodes(STATIC_LLENS, 288);
    private static final int[] STATIC_DCODES = lengthsToWriteCodes(STATIC_DLENS, 30);

    // -----------------------------------------------------------------------
    // Compressor: LZ77 tokenizer (hash chains + lazy matching, zlib-style)
    // feeding per-block stored/static/dynamic selection by exact bit cost.
    // -----------------------------------------------------------------------
    private static final int HASH_BITS = 15; // 3-byte single-entry table
    private static final int HASH_SIZE = 1 << HASH_BITS;
    private static final int HASH4_BITS = 16; // 4-byte chain table
    private static final int HASH4_SIZE = 1 << HASH4_BITS;
    // Tokens per block before forcing a flush. 16K matches zlib's lit_bufsize
    // at its default memLevel: smaller blocks let the Huffman tables re-adapt
    // to local statistics, which measurably wins on structured/binary data
    // and costs ~nothing on text (header overhead is amortized by cost-based
    // block-type selection).
    private static final int TOKENS_MAX = 1 << 14;

    // Tuning values mirror zlib's configuration_table — decades of empirical
    // tuning on the same algorithm, no reason to relitigate them.
    private static final class Cfg {
        final int good, maxLazy, nice, chain;
        final boolean lazy;
        Cfg(int good, int maxLazy, int nice, int chain, boolean lazy) {
            this.good = good;
            this.maxLazy = maxLazy;
            this.nice = nice;
            this.chain = chain;
            this.lazy = lazy;
        }
    }

    private static final Cfg[] LEVELS = {
        new Cfg(4, 4, 8, 4, false),       // 1
        new Cfg(4, 5, 16, 8, false),      // 2
        new Cfg(4, 6, 32, 32, false),     // 3
        new Cfg(4, 4, 16, 16, true),      // 4
        new Cfg(8, 16, 32, 32, true),     // 5
        new Cfg(8, 16, 128, 128, true),   // 6
        new Cfg(8, 32, 128, 256, true),   // 7
        new Cfg(32, 128, 258, 1024, true),// 8
        new Cfg(32, 258, 258, 4096, true),// 9
    };
    private static final Cfg OPTIMAL_CFG = new Cfg(258, 258, 258, 8192, false);

    // Compressor scratch state, reused across calls to avoid allocating and
    // zero-filling ~0.5 MiB per gzipCompress() — that fixed cost dominated
    // small (chat-message-sized) payloads. The JS original relies on
    // single-threaded execution; here each thread gets its own Scratch via
    // ThreadLocal, which preserves both the reuse win and thread safety.
    //
    // The hash/chain tables are never cleared between calls. Instead every
    // stored position is stamped with a per-call base offset (stamp =
    // base + i, base >= 1, slot value 0 = empty): entries from earlier calls
    // decode to a negative position and are treated as dead. Even if a stale
    // entry were followed, candidates are byte-verified, so the worst case is
    // wasted search time, never wrong output.
    private static final class Scratch {
        final int[] head4 = new int[HASH4_SIZE];
        final int[] head3 = new int[HASH_SIZE];
        final int[] prev = new int[WINDOW];
        final int[] tokens = new int[TOKENS_MAX];
        final int[] freqLit = new int[286];
        final int[] freqDist = new int[30];
        int base = 1;
        byte[] wbuf = new byte[1 << 16];
    }

    private static final ThreadLocal<Scratch> SCRATCH =
            ThreadLocal.withInitial(Scratch::new);

    private static final class Deflater {
        final int[] head4;
        final int[] head3;
        final int[] prev;
        // Token packing: literals are the byte value (>= 0); matches are
        // (1 << 31) | (dist << 9) | (len - 3), i.e. always negative.
        final int[] tokens;
        int nTok = 0;
        final int[] freqLit;
        final int[] freqDist;
        long extraBitsTotal = 0;
        int blockStart; // input offset where the current block begins
        int emittedTo;  // input offset covered by emitted tokens
        int matchDist = 0;
        final int base; // stamp offset for this call's hash table entries
        final Cfg cfg;
        final byte[] data;
        final BitWriter bw;
        final boolean optimal;
        final int dictLen;

        Deflater(Scratch s, byte[] data, int level, BitWriter bw, int dictLen) {
            head4 = s.head4;
            head3 = s.head3;
            prev = s.prev;
            tokens = s.tokens;
            freqLit = s.freqLit;
            freqDist = s.freqDist;
            this.data = data;
            this.bw = bw;
            // When dictLen > 0, data is (preset dictionary ++ payload): the
            // first dictLen bytes are never emitted, but matches may reach
            // into them (their hash chains live in the prebuilt DICT tables).
            this.dictLen = dictLen;
            this.blockStart = dictLen;
            this.emittedTo = dictLen;
            int lv = Math.min(10, Math.max(1, level));
            // Level 10 = optimal parse (see runOptimal). Capped to 8 MiB of
            // input — its scratch is ~20 bytes/input byte — above which it
            // degrades gracefully to level 9.
            optimal = lv >= 10 && data.length <= 1 << 23;
            cfg = optimal ? OPTIMAL_CFG : LEVELS[Math.min(9, lv) - 1];
            // Reset stamps before they could overflow int within this call.
            if (s.base > 0x7fffffff - data.length - 16) {
                Arrays.fill(s.head4, 0);
                Arrays.fill(s.head3, 0);
                Arrays.fill(s.prev, 0);
                s.base = 1;
            }
            base = s.base;
            s.base += data.length + 1;
            Arrays.fill(freqLit, 0);
            Arrays.fill(freqDist, 0);
        }

        void insert(int i) {
            final byte[] d = data;
            final int n = d.length;
            final int stamp = base + i;
            if (i + 4 <= n) {
                // One 4-byte load feeds both hash widths (the 3-byte hash
                // uses the low 24 bits) — same hash values, fewer loads.
                final int x = getIntLE(d, i);
                head3[((x & 0xffffff) * 0x9e3779b1) >>> (32 - HASH_BITS)] = stamp;
                final int h4 = (x * 0x9e3779b1) >>> (32 - HASH4_BITS);
                prev[i & WMASK] = head4[h4];
                head4[h4] = stamp;
            }
            else if (i + 3 <= n) {
                head3[hash3At(d, i)] = stamp;
            }
        }

        /**
         * Longest match at position i among hash-chain candidates. Candidates
         * are verified byte-by-byte, so stale/colliding chain entries can only
         * cost time, never correctness. Returns 0 if nothing >= MIN_MATCH.
         */
        int findMatch(int i, int prevLen) {
            final byte[] d = data;
            final int maxLen = Math.min(MAX_MATCH, d.length - i);
            if (maxLen < MIN_MATCH)
                return 0;
            final int limit = i - WINDOW;
            final int nice = Math.min(cfg.nice, maxLen);
            int chain = cfg.chain;
            // Only matches longer than the pending one matter, and a good
            // match in hand justifies a shallower search (zlib's good_length).
            int best = prevLen >= MIN_MATCH ? prevLen : MIN_MATCH - 1;
            if (best >= maxLen)
                return 0;
            if (prevLen >= cfg.good)
                chain >>= 2;
            int bestDist = 0;
            final int base = this.base;
            // Both hash widths from one 4-byte load, computed once and shared
            // by the payload and dictionary tiers (the JS original recomputes
            // them per tier). Same hash values, so identical candidate walks.
            final int h3;
            final int h4;
            if (maxLen >= 4) {
                final int x = getIntLE(d, i);
                h3 = ((x & 0xffffff) * 0x9e3779b1) >>> (32 - HASH_BITS);
                h4 = (x * 0x9e3779b1) >>> (32 - HASH4_BITS);
            }
            else {
                h3 = hash3At(d, i);
                h4 = 0; // unused: every consumer is guarded by maxLen >= 4
            }
            // Stored values are stamps (base + pos); stamps below this call's
            // base are stale entries from previous calls and decode negative.
            //
            // Tier 1: single-entry 3-byte probe — the only finder of length-3
            // matches (the chain table hashes 4 bytes). One candidate, no
            // chain.
            {
                int c3 = head3[h3] - base;
                if (c3 >= limit && c3 >= 0
                        && d[c3] == d[i] && d[c3 + 1] == d[i + 1] && d[c3 + 2] == d[i + 2]) {
                    int l = 3 + matchLen(d, c3 + 3, i + 3, maxLen - 3);
                    if (l > best) {
                        best = l;
                        bestDist = i - c3;
                    }
                }
            }
            // Tier 2: 4-byte hash chain walk. The screen bytes (first byte
            // and the byte a winning match must exceed) are hoisted out of
            // the walk — d is never written during compression, but the JIT
            // can't prove that, so it would reload them per candidate.
            // (cand >= limit && cand >= 0) collapses to one compare against
            // max(limit, 0). Identical candidates, identical decisions.
            if (maxLen >= 4 && best < nice) {
                int cand = head4[h4] - base;
                final int loLim = limit > 0 ? limit : 0;
                final byte first = d[i];
                byte scanByte = d[i + best];
                while (cand >= loLim && chain-- > 0) {
                    if (d[cand + best] == scanByte && d[cand] == first) {
                        int l = matchLen(d, cand, i, maxLen);
                        if (l > best) {
                            best = l;
                            bestDist = i - cand;
                            if (best >= nice)
                                break;
                            scanByte = d[i + best];
                        }
                    }
                    cand = prev[cand & WMASK] - base;
                }
            }
            // Preset-dictionary tiers (prebuilt once, position+1 stored,
            // 0 = empty). Entered only if the window still reaches the
            // dictionary region and the in-payload search didn't already hit
            // its quality targets.
            if (dictLen > 0 && best < nice && best < maxLen && limit < dictLen) {
                final int lo = limit > 0 ? limit : 0;
                int c3 = DICT_HEAD3[h3] - 1;
                if (c3 >= lo
                        && d[c3] == d[i] && d[c3 + 1] == d[i + 1] && d[c3 + 2] == d[i + 2]) {
                    int l = 3 + matchLen(d, c3 + 3, i + 3, maxLen - 3);
                    if (l > best) {
                        best = l;
                        bestDist = i - c3;
                    }
                }
                if (maxLen >= 4 && best < nice && chain > 0) {
                    final int[] dp = DICT_PREV;
                    int c2 = DICT_HEAD4[h4] - 1;
                    final byte first = d[i];
                    byte scanByte = d[i + best];
                    while (c2 >= lo && chain-- > 0) {
                        if (d[c2 + best] == scanByte && d[c2] == first) {
                            int l = matchLen(d, c2, i, maxLen);
                            if (l > best) {
                                best = l;
                                bestDist = i - c2;
                                if (best >= nice)
                                    break;
                                scanByte = d[i + best];
                            }
                        }
                        c2 = dp[c2] - 1;
                    }
                }
            }
            if (best < MIN_MATCH)
                return 0;
            matchDist = bestDist;
            return best;
        }

        void emitLit(int b) {
            tokens[nTok++] = b;
            freqLit[b]++;
            emittedTo++;
            if (nTok == TOKENS_MAX)
                flushBlock(false);
        }

        void emitMatch(int len, int dist) {
            tokens[nTok++] = (1 << 31) | (dist << 9) | (len - 3);
            int lc = LEN_TO_CODE[len - 3];
            freqLit[257 + lc]++;
            extraBitsTotal += LEN_EXTRA[lc];
            int dc = distToCode(dist);
            freqDist[dc]++;
            extraBitsTotal += DIST_EXTRA[dc];
            emittedTo += len;
            if (nTok == TOKENS_MAX)
                flushBlock(false);
        }

        void run() {
            final byte[] d = data;
            final int n = d.length;
            if (optimal) {
                runOptimal();
                flushBlock(true);
                return;
            }
            // Incompressible-input acceleration: after a long run of positions
            // where no match was found, searching every position is wasted
            // work (random/encrypted data never matches). Suppress
            // search+insert for a stretch that grows with the run length,
            // capped so that when the data turns compressible again at most
            // ~32 bytes of matches are missed. Skipped bytes are still emitted
            // as literals — only the *search* is skipped, so output is always
            // valid DEFLATE.
            int litRun = 0;
            int skipUntil = 0;
            if (cfg.lazy) {
                int i = dictLen;
                int prevLen = 0;
                int prevDist = 0;
                boolean avail = false; // a literal at i-1 pends a lazy decision
                while (i < n) {
                    int mLen = 0;
                    int mDist = 0;
                    if (n - i >= MIN_MATCH && i >= skipUntil) {
                        if (prevLen < cfg.maxLazy) {
                            mLen = findMatch(i, prevLen);
                            mDist = matchDist;
                            // A minimal match far away costs more bits than
                            // 3 literals.
                            if (mLen == MIN_MATCH && mDist > 4096)
                                mLen = 0;
                        }
                        insert(i);
                    }
                    if (prevLen >= MIN_MATCH && prevLen >= mLen) {
                        // The match found at i-1 wins; the byte at i is inside
                        // it.
                        emitMatch(prevLen, prevDist);
                        int end = i - 1 + prevLen;
                        for (int j = i + 1; j < end; j++)
                            insert(j);
                        i = end;
                        prevLen = 0;
                        avail = false;
                        litRun = 0;
                    }
                    else {
                        if (avail)
                            emitLit(d[i - 1] & 0xff);
                        prevLen = mLen;
                        prevDist = mDist;
                        avail = true;
                        i++;
                        if (mLen == 0 && ++litRun >= 96)
                            skipUntil = i + Math.min(litRun >> 5, 32);
                    }
                }
                if (avail)
                    emitLit(d[n - 1] & 0xff);
            }
            else {
                int i = dictLen;
                while (i < n) {
                    int mLen = 0;
                    if (n - i >= MIN_MATCH && i >= skipUntil) {
                        mLen = findMatch(i, 0);
                        insert(i);
                        if (mLen == MIN_MATCH && matchDist > 4096)
                            mLen = 0;
                    }
                    if (mLen >= MIN_MATCH) {
                        emitMatch(mLen, matchDist);
                        for (int j = i + 1; j < i + mLen; j++)
                            insert(j);
                        i += mLen;
                        litRun = 0;
                    }
                    else {
                        emitLit(d[i] & 0xff);
                        i++;
                        if (++litRun >= 96)
                            skipUntil = i + Math.min(litRun >> 5, 32);
                    }
                }
            }
            flushBlock(true);
        }

        /**
         * Level 10: optimal parse (zopfli-style, simplified).
         *
         * Levels 1-9 choose matches greedily (with one position of lazy
         * lookahead). The optimal parse instead records the longest match at
         * every position, then solves a shortest-path problem over the file
         * where edge weights are real Huffman bit costs: cost[i] = cheapest
         * way to encode the suffix starting at i. Because actual code lengths
         * depend on the parse and vice versa, the cost model and the parse
         * are alternated for three rounds (statics -> parse -> recount ->
         * reparse), which captures nearly all of the achievable gain.
         *
         * Candidate lengths are restricted to length-code bucket ends (the
         * longest length of each code, which reaches farthest for the same
         * bit cost) plus the full match length — lengths 3..10 each form
         * their own bucket, so short matches are still considered exactly.
         */
        void runOptimal() {
            final byte[] d = data;
            final int n = d.length;
            if (n == 0)
                return;
            // Pass 1: longest match (and its distance) at every position.
            final int dictLen = this.dictLen;
            final int[] mlen = new int[n];
            final int[] mdist = new int[n];
            for (int i = dictLen; i < n; i++) {
                if (n - i >= MIN_MATCH) {
                    int l = findMatch(i, 0);
                    if (l >= MIN_MATCH) {
                        mlen[i] = l;
                        mdist[i] = matchDist;
                    }
                    insert(i);
                }
            }
            // Candidate lengths: end of every length-code bucket.
            final int[] bucketEnd = new int[29];
            for (int c = 0; c < 28; c++)
                bucketEnd[c] = LEN_BASE[c] + (1 << LEN_EXTRA[c]) - 1;
            bucketEnd[28] = 258;
            // Bit-cost tables, seeded from the fixed Huffman code and refined
            // from the parse's own statistics on later rounds. Unused symbols
            // get a finite-but-high cost so the parse can still explore them.
            final double[] litBits = new double[256];
            final double[] lenSymBits = new double[29];
            final double[] distSymBits = new double[30];
            for (int b = 0; b < 256; b++)
                litBits[b] = STATIC_LLENS[b];
            for (int c = 0; c < 29; c++)
                lenSymBits[c] = STATIC_LLENS[257 + c];
            Arrays.fill(distSymBits, 5);
            final double[] cost = new double[n + 1];
            final int[] take = new int[n]; // bytes consumed at i (1 = literal)
            final int[] freqL = new int[286];
            final int[] freqD = new int[30];
            for (int round = 0; round < 3; round++) {
                cost[n] = 0;
                for (int i = n - 1; i >= dictLen; i--) {
                    double best = cost[i + 1] + litBits[d[i] & 0xff];
                    int bestTake = 1;
                    final int ml = Math.min(mlen[i], n - i);
                    if (ml >= MIN_MATCH) {
                        int dc = distToCode(mdist[i]);
                        double dBits = distSymBits[dc] + DIST_EXTRA[dc];
                        for (int c = 0; c < 29; c++) {
                            int l = bucketEnd[c] < ml ? bucketEnd[c] : ml;
                            int lc = LEN_TO_CODE[l - 3];
                            double v = cost[i + l] + lenSymBits[lc] + LEN_EXTRA[lc] + dBits;
                            if (v < best) {
                                best = v;
                                bestTake = l;
                            }
                            if (bucketEnd[c] >= ml)
                                break;
                        }
                    }
                    cost[i] = best;
                    take[i] = bestTake;
                }
                if (round == 2)
                    break;
                // Re-derive the cost model from this parse's real statistics.
                Arrays.fill(freqL, 0);
                Arrays.fill(freqD, 0);
                for (int i = dictLen; i < n;) {
                    int t = take[i];
                    if (t == 1) {
                        freqL[d[i] & 0xff]++;
                    }
                    else {
                        freqL[257 + LEN_TO_CODE[t - 3]]++;
                        freqD[distToCode(mdist[i])]++;
                    }
                    i += t;
                }
                freqL[256]++;
                int[] ll = buildCodeLengths(freqL, 286, 15);
                int[] dl = buildCodeLengths(freqD, 30, 15);
                for (int b = 0; b < 256; b++)
                    litBits[b] = ll[b] != 0 ? ll[b] : 14;
                for (int c = 0; c < 29; c++)
                    lenSymBits[c] = ll[257 + c] != 0 ? ll[257 + c] : 14;
                for (int c = 0; c < 30; c++)
                    distSymBits[c] = dl[c] != 0 ? dl[c] : 14;
            }
            // Emit the chosen parse through the normal block pipeline.
            for (int i = dictLen; i < n;) {
                int t = take[i];
                if (t == 1) {
                    emitLit(d[i] & 0xff);
                }
                else {
                    emitMatch(t, mdist[i]);
                }
                i += t;
            }
        }

        /** Emit the buffered tokens as the cheapest of stored/static/dynamic. */
        void flushBlock(boolean last) {
            final BitWriter bw = this.bw;
            freqLit[256]++; // end-of-block symbol
            // Exact bit costs for each block representation.
            long staticBits = 3 + extraBitsTotal;
            for (int s = 0; s < 286; s++)
                staticBits += (long) freqLit[s] * STATIC_LLENS[s];
            for (int dnum = 0; dnum < 30; dnum++)
                staticBits += (long) freqDist[dnum] * 5;
            int[] litLens = buildCodeLengths(freqLit, 286, 15);
            int[] distLens = buildCodeLengths(freqDist, 30, 15);
            DynHeader hdr = buildDynHeader(litLens, distLens);
            long dynBits = Long.MAX_VALUE;
            // zlib's inflater rejects an incomplete literal tree, which can
            // only arise for a near-empty block — where static wins anyway.
            // Guard it.
            int usedLit = 0;
            for (int s = 0; s < 286; s++)
                if (litLens[s] != 0)
                    usedLit++;
            if (usedLit >= 2 && hdr != null) {
                dynBits = 3 + hdr.bits + extraBitsTotal;
                for (int s = 0; s < 286; s++)
                    dynBits += (long) freqLit[s] * litLens[s];
                for (int dnum = 0; dnum < 30; dnum++)
                    dynBits += (long) freqDist[dnum] * distLens[dnum];
            }
            final int rawLen = emittedTo - blockStart;
            final int chunks = Math.max(1, (rawLen + 65534) / 65535);
            final long storedBits = chunks * 42L + rawLen * 8L; // 42 = 3 + pad(<=7) + LEN/NLEN
            if (storedBits <= staticBits && storedBits <= dynBits) {
                writeStored(last, rawLen);
            }
            else if (dynBits < staticBits) {
                bw.writeBits(last ? 1 : 0, 1);
                bw.writeBits(2, 2);
                writeDynHeader(bw, hdr);
                writeTokens(lengthsToWriteCodes(litLens, 286), litLens,
                        lengthsToWriteCodes(distLens, 30), distLens);
            }
            else {
                bw.writeBits(last ? 1 : 0, 1);
                bw.writeBits(1, 2);
                writeTokens(STATIC_LCODES, STATIC_LLENS, STATIC_DCODES, STATIC_DLENS);
            }
            Arrays.fill(freqLit, 0);
            Arrays.fill(freqDist, 0);
            extraBitsTotal = 0;
            nTok = 0;
            blockStart = emittedTo;
        }

        void writeStored(boolean last, int rawLen) {
            final BitWriter bw = this.bw;
            int off = blockStart;
            int remaining = rawLen;
            do {
                int n = Math.min(remaining, 65535);
                boolean fin = last && n == remaining;
                bw.writeBits(fin ? 1 : 0, 1);
                bw.writeBits(0, 2);
                bw.alignToByte();
                bw.writeByte(n & 0xff);
                bw.writeByte(n >>> 8);
                bw.writeByte(~n & 0xff);
                bw.writeByte((~n >>> 8) & 0xff);
                bw.writeBytes(data, off, n);
                off += n;
                remaining -= n;
            } while (remaining > 0);
        }

        void writeTokens(int[] lCodes, int[] lLens, int[] dCodes, int[] dLens) {
            final BitWriter bw = this.bw;
            final int[] tokens = this.tokens;
            final int nTok = this.nTok;
            for (int t = 0; t < nTok; t++) {
                int tok = tokens[t];
                if (tok >= 0) {
                    bw.writeBits(lCodes[tok], lLens[tok]);
                }
                else {
                    int len = (tok & 0xff) + 3;
                    int dist = (tok >>> 9) & 0xffff;
                    int lc = LEN_TO_CODE[len - 3];
                    int sym = 257 + lc;
                    bw.writeBits(lCodes[sym], lLens[sym]);
                    bw.writeBits(len - LEN_BASE[lc], LEN_EXTRA[lc]);
                    int dc = distToCode(dist);
                    bw.writeBits(dCodes[dc], dLens[dc]);
                    bw.writeBits(dist - DIST_BASE[dc], DIST_EXTRA[dc]);
                }
            }
            bw.writeBits(lCodes[256], lLens[256]); // end of block
        }
    }

    private static final class DynHeader {
        int hlit, hdist, hclen;
        int[] clLens, clCodes, rleSym, rleVal, rleBits;
        int rleCount;
        long bits;
    }

    private static DynHeader buildDynHeader(int[] litLens, int[] distLens) {
        int hlit = 286;
        while (hlit > 257 && litLens[hlit - 1] == 0)
            hlit--;
        int hdist = 30;
        while (hdist > 1 && distLens[hdist - 1] == 0)
            hdist--;
        final int m = hlit + hdist;
        int[] combined = new int[m];
        System.arraycopy(litLens, 0, combined, 0, hlit);
        System.arraycopy(distLens, 0, combined, hlit, hdist);
        // Run-length encode the code lengths into the 0..18 alphabet:
        // 16 = repeat previous 3-6, 17 = zeros 3-10, 18 = zeros 11-138.
        int[] rleSym = new int[m];
        int[] rleVal = new int[m];
        int[] rleBits = new int[m];
        int r = 0;
        int i = 0;
        while (i < m) {
            int v = combined[i];
            int run = 1;
            while (i + run < m && combined[i + run] == v)
                run++;
            i += run;
            if (v == 0) {
                while (run >= 11) {
                    int t = Math.min(run, 138);
                    rleSym[r] = 18;
                    rleVal[r] = t - 11;
                    rleBits[r] = 7;
                    r++;
                    run -= t;
                }
                if (run >= 3) {
                    rleSym[r] = 17;
                    rleVal[r] = run - 3;
                    rleBits[r] = 3;
                    r++;
                    run = 0;
                }
                while (run-- > 0) {
                    rleSym[r] = 0;
                    rleVal[r] = 0;
                    rleBits[r] = 0;
                    r++;
                }
            }
            else {
                rleSym[r] = v;
                rleVal[r] = 0;
                rleBits[r] = 0;
                r++;
                run--;
                while (run >= 3) {
                    int t = Math.min(run, 6);
                    rleSym[r] = 16;
                    rleVal[r] = t - 3;
                    rleBits[r] = 2;
                    r++;
                    run -= t;
                }
                while (run-- > 0) {
                    rleSym[r] = v;
                    rleVal[r] = 0;
                    rleBits[r] = 0;
                    r++;
                }
            }
        }
        int[] clFreq = new int[19];
        for (int k = 0; k < r; k++)
            clFreq[rleSym[k]]++;
        int[] clLens = buildCodeLengths(clFreq, 19, 7);
        // zlib rejects an incomplete code-length tree; a single-symbol tree is
        // incomplete. Bail out to static/stored in that (pathological) case.
        int usedCl = 0;
        for (int k = 0; k < 19; k++)
            if (clLens[k] != 0)
                usedCl++;
        if (usedCl < 2)
            return null;
        int[] clCodes = lengthsToWriteCodes(clLens, 19);
        int hclen = 19;
        while (hclen > 4 && clLens[CL_ORDER[hclen - 1]] == 0)
            hclen--;
        long bits = 14 + hclen * 3L;
        for (int k = 0; k < r; k++)
            bits += clLens[rleSym[k]] + rleBits[k];
        DynHeader h = new DynHeader();
        h.hlit = hlit;
        h.hdist = hdist;
        h.hclen = hclen;
        h.clLens = clLens;
        h.clCodes = clCodes;
        h.rleSym = rleSym;
        h.rleVal = rleVal;
        h.rleBits = rleBits;
        h.rleCount = r;
        h.bits = bits;
        return h;
    }

    private static void writeDynHeader(BitWriter bw, DynHeader h) {
        bw.writeBits(h.hlit - 257, 5);
        bw.writeBits(h.hdist - 1, 5);
        bw.writeBits(h.hclen - 4, 4);
        for (int k = 0; k < h.hclen; k++)
            bw.writeBits(h.clLens[CL_ORDER[k]], 3);
        for (int k = 0; k < h.rleCount; k++) {
            int sym = h.rleSym[k];
            bw.writeBits(h.clCodes[sym], h.clLens[sym]);
            if (h.rleBits[k] > 0)
                bw.writeBits(h.rleVal[k], h.rleBits[k]);
        }
    }

    // -----------------------------------------------------------------------
    // Decompressor (inflate). Treats input as hostile: every field validated,
    // output capped, all back-references bounds-checked.
    // -----------------------------------------------------------------------
    private static final class Inflater {
        byte[] out;
        int outLen = 0;
        int outStart = 0;
        final BitReader br;
        final int maxOut;

        Inflater(BitReader br, int maxOut, long sizeHint, byte[] dict) {
            this.br = br;
            this.maxOut = maxOut;
            // Physical capacity may exceed the logical limit by up to
            // MAX_MATCH so the hot loop can write one token without bounds
            // checks; the logical limit is enforced in reserve() and again
            // after the final block. sizeHint sizes the buffer up front to
            // skip grow-and-copy cycles; it is only a hint — never trusted
            // beyond maxOut, and the caller caps it at the maximum possible
            // DEFLATE expansion of the input.
            int dlen = dict == null ? 0 : dict.length;
            long cap = dlen + Math.min(
                    Math.max(256, sizeHint) + MAX_MATCH,
                    Math.max(256, (long) maxOut) + MAX_MATCH);
            out = new byte[(int) Math.min(cap, Integer.MAX_VALUE - 8)];
            if (dict != null) {
                // A preset dictionary primes the back-reference window; it is
                // not part of the output (run() slices it off) and does not
                // count against maxOut.
                System.arraycopy(dict, 0, out, 0, dlen);
                outStart = dlen;
                outLen = dlen;
            }
        }

        /**
         * Guarantee room for `extra` more bytes. Capacity invariant: while
         * produced output (outLen - outStart) <= maxOut, the buffer can
         * absorb a full token (MAX_MATCH).
         */
        void reserve(int extra) {
            final long limit = (long) maxOut + outStart;
            if (outLen > limit)
                throw corrupt("decompressed size exceeds limit (" + maxOut + " bytes)");
            final long needed = (long) outLen + extra;
            if (needed > limit + MAX_MATCH)
                throw corrupt("decompressed size exceeds limit (" + maxOut + " bytes)");
            if (needed <= out.length)
                return;
            if (needed > Integer.MAX_VALUE - 8)
                throw corrupt("decompressed size exceeds limit (" + maxOut + " bytes)");
            long cap = (long) out.length * 2;
            while (cap < needed)
                cap *= 2;
            if (cap > limit + MAX_MATCH)
                cap = limit + MAX_MATCH;
            out = Arrays.copyOf(out, (int) Math.min(cap, Integer.MAX_VALUE - 8));
        }

        byte[] run() {
            final BitReader br = this.br;
            int last;
            do {
                last = br.readBits(1);
                int type = br.readBits(2);
                if (type == 0)
                    storedBlock();
                else if (type == 1)
                    huffmanBlock(FIXED_LIT, FIXED_DIST);
                else if (type == 2) {
                    HuffDecoder[] hd = readDynHeader();
                    huffmanBlock(hd[0], hd[1]);
                }
                else
                    throw corrupt("invalid block type 3");
            } while (last == 0);
            if (outLen - outStart > maxOut)
                throw corrupt("decompressed size exceeds limit (" + maxOut + " bytes)");
            return Arrays.copyOfRange(out, outStart, outLen);
        }

        void storedBlock() {
            final BitReader br = this.br;
            br.alignToByte();
            int len = br.readBits(16);
            int nlen = br.readBits(16);
            if ((len ^ 0xffff) != nlen)
                throw corrupt("stored block LEN/NLEN mismatch");
            reserve(len);
            br.readBytes(out, outLen, len);
            outLen += len;
        }

        HuffDecoder[] readDynHeader() {
            final BitReader br = this.br;
            int hlit = br.readBits(5) + 257;
            int hdist = br.readBits(5) + 1;
            int hclen = br.readBits(4) + 4;
            if (hlit > 286)
                throw corrupt("invalid HLIT");
            if (hdist > 30)
                throw corrupt("invalid HDIST");
            int[] clLens = new int[19];
            for (int k = 0; k < hclen; k++)
                clLens[CL_ORDER[k]] = br.readBits(3);
            HuffDecoder clDec = new HuffDecoder(clLens, 0, 19, MODE_GENERIC);
            int[] lens = new int[hlit + hdist];
            int i = 0;
            while (i < hlit + hdist) {
                int sym = br.decodeSym(clDec);
                if (sym < 16) {
                    lens[i++] = sym;
                }
                else {
                    int rep;
                    int val = 0;
                    if (sym == 16) {
                        if (i == 0)
                            throw corrupt("code-length repeat with no previous length");
                        val = lens[i - 1];
                        rep = 3 + br.readBits(2);
                    }
                    else if (sym == 17) {
                        rep = 3 + br.readBits(3);
                    }
                    else {
                        rep = 11 + br.readBits(7);
                    }
                    if (i + rep > hlit + hdist)
                        throw corrupt("code-length repeat overflows");
                    while (rep-- > 0)
                        lens[i++] = val;
                }
            }
            if (lens[256] == 0)
                throw corrupt("dynamic block has no end-of-block code");
            HuffDecoder lit = new HuffDecoder(lens, 0, hlit, MODE_LITLEN);
            HuffDecoder dist = new HuffDecoder(lens, hlit, hdist, MODE_DIST);
            return new HuffDecoder[] { lit, dist };
        }

        /**
         * Decode one Huffman-coded block. The bit-reader and output state live
         * in locals for the duration of the loop (written back on exit and
         * around reserve() calls) — this is the inflate hot path, and avoiding
         * per-symbol field/method traffic roughly doubles throughput.
         */
        void huffmanBlock(HuffDecoder lit, HuffDecoder distDec) {
            final BitReader br = this.br;
            final byte[] buf = br.buf;
            final int end = br.end;
            // 64-bit bit buffer (vs the JS original's int): one branchless
            // 8-byte refill holds >= 56 bits, and a full token needs at most
            // 48 (length symbol 15 + extra 5 + distance symbol 15 + extra
            // 13), so the whole token decodes with no mid-token refills.
            // Bits above bitCnt are never garbage: they are either zero or
            // duplicates of the bytes at pos.. (the tail of the 8-byte load
            // we didn't advance past), so re-ORing the same bytes on a later
            // refill is a no-op — the libdeflate invariant.
            final int safeEnd = end - 8;
            int pos = br.pos;
            long bitBuf = br.bitBuf & 0xffffffffL;
            int bitCnt = br.bitCnt;
            final int[] litFast = lit.fast;
            final int[] distFast = distDec.fast;
            byte[] out = this.out;
            int outLen = this.outLen;
            for (;;) {
                // One token writes at most MAX_MATCH bytes; top up capacity
                // once per iteration so the writes below need no per-byte
                // checks.
                if (outLen + MAX_MATCH > out.length) {
                    this.outLen = outLen;
                    reserve(MAX_MATCH);
                    out = this.out;
                }
                // Refill to >= 56 bits: branchless 8-byte load away from the
                // input tail, byte-at-a-time (fully draining) near it.
                if (pos <= safeEnd) {
                    bitBuf |= getLongLE(buf, pos) << bitCnt;
                    pos += (63 - bitCnt) >> 3;
                    bitCnt |= 56;
                }
                else {
                    while (bitCnt <= 55 && pos < end) {
                        bitBuf |= (buf[pos++] & 0xffL) << bitCnt;
                        bitCnt += 8;
                    }
                }
                // Packed-entry decode: the table entry carries kind, base, and
                // extra-bit count, so the common path below is lookup + shifts
                // with no secondary table lookups or symbol-range branches.
                int e = litFast[(int) bitBuf & FAST_MASK];
                int l = e & 0xf;
                if (l == 0 || l > bitCnt) {
                    e = coldEntry(lit, MODE_LITLEN, (int) bitBuf, bitCnt);
                    l = e & 0xf;
                }
                bitBuf >>>= l;
                bitCnt -= l;
                final int kind = e & 0x30;
                if (kind == KIND_LITERAL) {
                    out[outLen++] = (byte) (e >>> 8);
                    continue;
                }
                if (kind == KIND_EOB) {
                    // Rewind whole buffered bytes so the shared BitReader
                    // keeps its int-sized invariant (bitCnt <= 31, bits above
                    // bitCnt zero) for the byte-oriented code that follows a
                    // block. The rewound bytes were loaded but not consumed.
                    while (bitCnt >= 8) {
                        pos--;
                        bitCnt -= 8;
                    }
                    br.pos = pos;
                    br.bitBuf = (int) (bitBuf & ((1L << bitCnt) - 1));
                    br.bitCnt = bitCnt;
                    this.outLen = outLen;
                    return;
                }
                int nx = (e >>> 17) & 0x7;
                if (nx > bitCnt)
                    throw corrupt("unexpected end of compressed data");
                final int len = ((e >>> 8) & 0x1ff) + ((int) bitBuf & ((1 << nx) - 1));
                bitBuf >>>= nx;
                bitCnt -= nx;
                e = distFast[(int) bitBuf & FAST_MASK];
                l = e & 0xf;
                if (l == 0 || l > bitCnt) {
                    e = coldEntry(distDec, MODE_DIST, (int) bitBuf, bitCnt);
                    l = e & 0xf;
                }
                bitBuf >>>= l;
                bitCnt -= l;
                nx = (e >>> 23) & 0xf;
                if (nx > bitCnt)
                    throw corrupt("unexpected end of compressed data");
                final int dist = ((e >>> 8) & 0x7fff) + ((int) bitBuf & ((1 << nx) - 1));
                bitBuf >>>= nx;
                bitCnt -= nx;
                if (dist > outLen)
                    throw corrupt("back-reference before output start");
                final int src = outLen - dist;
                if (len <= 24) {
                    // Short copies: a plain loop beats any bulk-call overhead.
                    for (int k = 0; k < len; k++)
                        out[outLen + k] = out[src + k];
                    outLen += len;
                }
                else if (dist >= len) {
                    // Non-overlapping: single bulk copy.
                    System.arraycopy(out, src, out, outLen, len);
                    outLen += len;
                }
                else if (dist == 1) {
                    // Run of one byte — memset-speed fill.
                    Arrays.fill(out, outLen, outLen + len, out[src]);
                    outLen += len;
                }
                else {
                    // Overlapping reference replicates a dist-byte period
                    // (RFC 1951). Copy one period, then repeatedly copy from
                    // the pattern start with a chunk that doubles each step.
                    // The destination offset stays a multiple of dist (except
                    // the final partial chunk), so phase is preserved, and
                    // source [src, src+c) never overlaps destination
                    // [outLen+done, +c): O(log(len/dist)) bulk moves instead
                    // of len byte writes.
                    System.arraycopy(out, src, out, outLen, dist);
                    int done = dist;
                    while (done < len) {
                        int c = done < len - done ? done : len - done;
                        System.arraycopy(out, src, out, outLen + done, c);
                        done += c;
                    }
                    outLen += len;
                }
            }
        }
    }

    // -----------------------------------------------------------------------
    // gzip framing (RFC 1952)
    // -----------------------------------------------------------------------
    private static final int DEFAULT_MAX_OUTPUT = 256 * 1024 * 1024; // 256 MiB

    /** Compress to gzip at the balanced default level 6. */
    public static byte[] gzipCompress(byte[] data) {
        return gzipCompress(data, 6);
    }

    /**
     * Compress to a standard gzip stream. level 1 = fastest, 9 = smallest
     * greedy, 6 = balanced default (mirrors zlib's convention). Level 10 is
     * an optimal parse (zopfli-style): typically 2-3% smaller than level 9
     * and smaller than native zlib -9, at file-transfer speeds — use it for
     * attachments, not per-keystroke messages.
     */
    public static byte[] gzipCompress(byte[] data, int level) {
        Scratch s = SCRATCH.get();
        BitWriter bw = new BitWriter(s);
        // 10-byte header: magic, deflate, no flags, zero mtime (no metadata
        // leaks — timestamps are a fingerprinting surface), XFL 0, OS 255.
        bw.writeByte(0x1f);
        bw.writeByte(0x8b);
        bw.writeByte(8);
        bw.writeByte(0);
        bw.writeByte(0);
        bw.writeByte(0);
        bw.writeByte(0);
        bw.writeByte(0);
        bw.writeByte(0);
        bw.writeByte(0xff);
        new Deflater(s, data, level, bw, 0).run();
        bw.alignToByte();
        int crc = crc32(data);
        bw.writeByte(crc);
        bw.writeByte(crc >>> 8);
        bw.writeByte(crc >>> 16);
        bw.writeByte(crc >>> 24);
        int isize = data.length;
        bw.writeByte(isize);
        bw.writeByte(isize >>> 8);
        bw.writeByte(isize >>> 16);
        bw.writeByte(isize >>> 24);
        return bw.finish();
    }

    /** Decompress with the default 256 MiB zip-bomb guard. */
    public static byte[] gzipDecompress(byte[] data) {
        return gzipDecompress(data, DEFAULT_MAX_OUTPUT);
    }

    /**
     * Decompress a gzip stream produced by any conforming compressor.
     * Throws CorruptDataException on malformed/truncated/oversized input.
     * maxOutputBytes is the zip-bomb guard — set it to the largest file
     * your application is willing to materialize.
     */
    public static byte[] gzipDecompress(byte[] data, int maxOutputBytes) {
        final int off = parseGzipHeader(data);
        final BitReader br = new BitReader(data, off, data.length);
        // ISIZE from the trailer as an allocation hint, capped by the maximum
        // expansion DEFLATE permits (1032:1) so a forged value cannot force a
        // large allocation from a tiny input.
        final int n = data.length;
        final long claimed = (data[n - 4] & 0xffL) | (data[n - 3] & 0xffL) << 8
                | (data[n - 2] & 0xffL) << 16 | (data[n - 1] & 0xffL) << 24;
        final long sizeHint = Math.min(claimed, (long) (n - off) * 1032 + 64);
        final byte[] out = new Inflater(br, maxOutputBytes, sizeHint, null).run();
        br.alignToByte();
        final int crc = br.readBits(16) | (br.readBits(16) << 16);
        final int isize = br.readBits(16) | (br.readBits(16) << 16);
        if (crc != crc32(out))
            throw corrupt("CRC32 mismatch");
        if (isize != out.length)
            throw corrupt("length mismatch");
        if (br.bitsRemaining() != 0)
            throw corrupt("trailing data after gzip stream");
        return out;
    }

    private static int parseGzipHeader(byte[] b) {
        // 10-byte header + 8-byte trailer + at least one block bit.
        if (b.length < 19)
            throw corrupt("input too short to be gzip");
        if ((b[0] & 0xff) != 0x1f || (b[1] & 0xff) != 0x8b)
            throw corrupt("not a gzip stream");
        if ((b[2] & 0xff) != 8)
            throw corrupt("unsupported compression method");
        final int flg = b[3] & 0xff;
        if ((flg & 0xe0) != 0)
            throw corrupt("reserved gzip flag bits set");
        int p = 10;
        if ((flg & 4) != 0) {
            // FEXTRA
            if (p + 2 > b.length)
                throw corrupt("truncated gzip FEXTRA");
            int xlen = (b[p] & 0xff) | (b[p + 1] & 0xff) << 8;
            p += 2 + xlen;
            if (p > b.length)
                throw corrupt("truncated gzip FEXTRA");
        }
        if ((flg & 8) != 0) {
            // FNAME, zero-terminated
            while (p < b.length && b[p] != 0)
                p++;
            if (p >= b.length)
                throw corrupt("truncated gzip FNAME");
            p++;
        }
        if ((flg & 16) != 0) {
            // FCOMMENT
            while (p < b.length && b[p] != 0)
                p++;
            if (p >= b.length)
                throw corrupt("truncated gzip FCOMMENT");
            p++;
        }
        if ((flg & 2) != 0) {
            // FHCRC
            p += 2;
            if (p > b.length)
                throw corrupt("truncated gzip FHCRC");
        }
        if (p + 8 >= b.length)
            throw corrupt("gzip stream has no deflate payload");
        return p;
    }

    // -----------------------------------------------------------------------
    // Application-level helpers
    // -----------------------------------------------------------------------
    /**
     * Magic-byte sniff for formats that are already entropy-coded — JPEG,
     * PNG, WebP, GIF, AVIF/HEIC/MP4, MKV/WebM, Ogg, FLAC, MP3, and common
     * archive formats. Recompressing these wastes CPU for ~0% gain.
     */
    public static boolean isLikelyPrecompressed(byte[] b) {
        if (b.length < 12)
            return false;
        // image
        if ((b[0] & 0xff) == 0xff && (b[1] & 0xff) == 0xd8 && (b[2] & 0xff) == 0xff)
            return true; // JPEG
        if ((b[0] & 0xff) == 0x89 && b[1] == 0x50 && b[2] == 0x4e && b[3] == 0x47)
            return true; // PNG
        if (b[0] == 0x47 && b[1] == 0x49 && b[2] == 0x46 && b[3] == 0x38)
            return true; // GIF8
        if (b[0] == 0x52 && b[1] == 0x49 && b[2] == 0x46 && b[3] == 0x46
                && b[8] == 0x57 && b[9] == 0x45 && b[10] == 0x42 && b[11] == 0x50)
            return true; // RIFF....WEBP (plain RIFF/WAVE is NOT precompressed)
        // ISO-BMFF: MP4/MOV/HEIC/AVIF — "ftyp" at offset 4
        if (b[4] == 0x66 && b[5] == 0x74 && b[6] == 0x79 && b[7] == 0x70)
            return true;
        if (b[0] == 0x1a && b[1] == 0x45 && (b[2] & 0xff) == 0xdf && (b[3] & 0xff) == 0xa3)
            return true; // Matroska/WebM
        if (b[0] == 0x4f && b[1] == 0x67 && b[2] == 0x67 && b[3] == 0x53)
            return true; // OggS
        if (b[0] == 0x66 && b[1] == 0x4c && b[2] == 0x61 && b[3] == 0x43)
            return true; // fLaC
        if (b[0] == 0x49 && b[1] == 0x44 && b[2] == 0x33)
            return true; // MP3 ID3
        // archives / compressed streams
        if (b[0] == 0x1f && (b[1] & 0xff) == 0x8b)
            return true; // gzip
        if (b[0] == 0x50 && b[1] == 0x4b)
            return true; // zip/jar/docx/apk
        if (b[0] == 0x28 && (b[1] & 0xff) == 0xb5 && b[2] == 0x2f && (b[3] & 0xff) == 0xfd)
            return true; // zstd
        if ((b[0] & 0xff) == 0xfd && b[1] == 0x37 && b[2] == 0x7a && b[3] == 0x58
                && b[4] == 0x5a)
            return true; // xz
        if (b[0] == 0x42 && b[1] == 0x5a && b[2] == 0x68)
            return true; // bzip2
        if (b[0] == 0x37 && b[1] == 0x7a && (b[2] & 0xff) == 0xbc && (b[3] & 0xff) == 0xaf)
            return true; // 7z
        if (b[0] == 0x52 && b[1] == 0x61 && b[2] == 0x72 && b[3] == 0x21)
            return true; // rar
        return false;
    }

    /** Result of compressSmart: data plus whether it is gzip. */
    public static final class SmartResult {
        /** true if data is gzip and the receiver should decompress it */
        public final boolean compressed;
        public final byte[] data;
        SmartResult(boolean compressed, byte[] data) {
            this.compressed = compressed;
            this.data = data;
        }
    }

    /** compressSmart at the balanced default level 6. */
    public static SmartResult compressSmart(byte[] data) {
        return compressSmart(data, 6);
    }

    /**
     * Compress unless it isn't worth it: skips known-precompressed formats
     * outright and falls back to the original bytes when gzip doesn't win.
     * Carry the `compressed` flag in your message envelope.
     */
    public static SmartResult compressSmart(byte[] data, int level) {
        if (isLikelyPrecompressed(data))
            return new SmartResult(false, data);
        byte[] gz = gzipCompress(data, level);
        if (gz.length >= data.length)
            return new SmartResult(false, data);
        return new SmartResult(true, gz);
    }

    // -----------------------------------------------------------------------
    // Chat-message compression with a preset dictionary.
    //
    // A bare gzip stream starts cold: 18 bytes of framing, empty match
    // window, fresh Huffman statistics. Typical chat messages (50-500 bytes)
    // barely compress that way. DEFLATE's preset-dictionary mechanism fixes
    // this: both sides pre-load the 32 KiB window with shared,
    // frequency-ordered sample text, so the very first byte of a message can
    // back-reference common phrases, JSON envelope keys, URLs, and emoji.
    //
    // The dictionary is a versioned protocol artifact: byte 1 of the frame
    // is its id. Changing CHAT_DICT_TEXT in any way is a wire-format break —
    // add a new id instead. Most-frequent strings go LAST (closest to the
    // data = shortest distances = fewest bits, per the zlib setDictionary
    // guidance).
    //
    // Frame layout (6 bytes overhead vs gzip's 18):
    //   byte 0      0xC4 magic
    //   byte 1      dictionary id (0 = none, 1 = chat dictionary v1)
    //   bytes 2..   raw DEFLATE stream (RFC 1951)
    //   last 4      CRC32 of the plaintext, little-endian
    // -----------------------------------------------------------------------
    private static final int MSG_MAGIC = 0xc4;
    private static final int DICT_ID_NONE = 0;
    private static final int DICT_ID_CHAT_V1 = 1;
    private static final int DICT_ID_RAW = 2; // payload is plaintext, not deflate

    // Byte-identical to CHAT_DICT_TEXT in Void-Squeeze.js (machine-generated
    // escapes; verified by CRC32 0x3067ED03 / length 2393 in the test
    // suite). The emoji line is stored as UTF-16 code units identical to
    // the JS string's, so UTF-8 encoding yields the same bytes. Compile
    // with -encoding UTF-8.
    private static final String CHAT_DICT_TEXT =
        "{\"v\":1,\"type\":\"message\",\"channelId\":\"\",\"communityId\":\"\"" +
        ",\"signingPublicKey\":\"\",\"boxPublicKey\":\"\",\"displayName\":\"\"" +
        ",\"announceNonce\":\"\",\"nonce\":\"\",\"sig\":\"\",\"joinSig\":\"\"" +
        ",\"joinTs\":,\"ts\":,\"kind\":\"\",\"body\":\"\",\"text\":\"\",\"rep" +
        "ly\":{\"id\":\"\",\"edit\":true,\"reaction\":\"\",\"attachment\":{\"" +
        "name\":\"\",\"size\":,\"mime\":\"image/png\",\"compressed\":true},\"" +
        "members\":[],\"ok\":true,false,null}\nhttps://www.youtube.com/watch?" +
        "v= https://github.com/ https://imgur.com/ http://localhost: .onion/ " +
        ".com/ .org/ .net/ 😂😂😂🤣\uD83D" +
        "\uDC80😭❤️🔥👍✨🙏" +
        "😊🎉😍🥲🫠👀" +
        "💯🤔😅\n```\n``` **bold** _italic_ ~~s" +
        "trike~~ > quote\n- list\n* item\nI'll we'll you'll he's she's it's t" +
        "hat's there's what's let's I've you've we've they've isn't aren't wa" +
        "sn't doesn't didn't couldn't wouldn't shouldn't can't won't don't I'" +
        "m you're we're good morning good night see you later talk to you lat" +
        "er be right back on my way no worries no problem of course sounds go" +
        "od to me let me know what do you think how are you are you there did" +
        " you see I just wanted to say thank you so much I think that I would" +
        " like to do you want to going to have to is there a way to can you s" +
        "end me the file the image the link should because people really litt" +
        "le never always still being before after right where which while the" +
        "se those them then than tonight tomorrow yesterday today here when o" +
        "ver only also very about there would could other into just like some" +
        " time know good work make want need going great think yeah okay sure" +
        " haha lol thanks please right will your what have from they this bee" +
        "n said who oil its now find long down day did get has see way him tw" +
        "o how its out use her can had his one our man new old all but not en" +
        "t ion tio ati ing ed er ly es re in on at en nd ti es or te and the " +
        "you that was for are with his they this have from one had word but w" +
        "hat some can out other were all there when up use and a to in is you" +
        " that it he was for on are as with his they I at be this have from o" +
        "r one had by word but not what all were we when your can said there " +
        "use an each which she do how their if will up other about out many t" +
        "hen them these so some her would make like him into time has look tw" +
        "o more write go see number no way could people my than first water b" +
        "een call who its now find long down day did get come made may part ?" +
        "!... :) :D ;) <3 ok\n. , ! ? \" ' ( ) [ ] { } : ;  the  and  you  to" +
        "  a  of  is  in  it  I  that  for  on  with ";

    private static final byte[] CHAT_DICTIONARY =
            CHAT_DICT_TEXT.getBytes(StandardCharsets.UTF_8);

    /** The chat dictionary, exported for interop tests and other clients. */
    public static byte[] chatDictionary() {
        return CHAT_DICTIONARY.clone();
    }

    // Dictionary hash chains, built once at class load (position+1 stored,
    // 0 = empty; DICT_PREV is indexed by position directly). Because the
    // dictionary is immutable, priming costs nothing per message — findMatch
    // consults these as a second phase when the window reaches the region.
    private static final int[] DICT_HEAD3 = new int[HASH_SIZE];
    private static final int[] DICT_HEAD4 = new int[HASH4_SIZE];
    private static final int[] DICT_PREV = new int[CHAT_DICTIONARY.length];
    static {
        byte[] d = CHAT_DICTIONARY;
        for (int i = 0; i + 3 <= d.length; i++) {
            DICT_HEAD3[hash3At(d, i)] = i + 1;
            if (i + 4 <= d.length) {
                int h = hash4At(d, i);
                DICT_PREV[i] = DICT_HEAD4[h];
                DICT_HEAD4[h] = i + 1;
            }
        }
    }

    /** compressMessage at the default level 9. */
    public static byte[] compressMessage(byte[] data) {
        return compressMessage(data, 9);
    }

    /**
     * Compress a chat message with the shared preset dictionary. Default
     * level 9: messages are small, so the extra search effort costs
     * microseconds and the bytes saved ride every hop of the network.
     *
     * @param data plaintext message bytes (compress BEFORE seal)
     */
    public static byte[] compressMessage(byte[] data, int level) {
        final int dlen = CHAT_DICTIONARY.length;
        byte[] combined = new byte[dlen + data.length];
        System.arraycopy(CHAT_DICTIONARY, 0, combined, 0, dlen);
        System.arraycopy(data, 0, combined, dlen, data.length);
        Scratch s = SCRATCH.get();
        BitWriter bw = new BitWriter(s);
        bw.writeByte(MSG_MAGIC);
        bw.writeByte(DICT_ID_CHAT_V1);
        new Deflater(s, combined, level, bw, dlen).run();
        bw.alignToByte();
        final int crc = crc32(data);
        bw.writeByte(crc);
        bw.writeByte(crc >>> 8);
        bw.writeByte(crc >>> 16);
        bw.writeByte(crc >>> 24);
        byte[] framed = bw.finish();
        if (framed.length < data.length + 6)
            return framed;
        // Incompressible (emoji-free gibberish, foreign scripts, key
        // material): ship the plaintext in a raw frame so the worst case is
        // exactly +6 bytes, never frame-plus-failed-deflate.
        byte[] raw = new byte[data.length + 6];
        raw[0] = (byte) MSG_MAGIC;
        raw[1] = (byte) DICT_ID_RAW;
        System.arraycopy(data, 0, raw, 2, data.length);
        final int p = raw.length - 4;
        raw[p] = (byte) crc;
        raw[p + 1] = (byte) (crc >>> 8);
        raw[p + 2] = (byte) (crc >>> 16);
        raw[p + 3] = (byte) (crc >>> 24);
        return raw;
    }

    /** decompressMessage with the default 1 MiB zip-bomb guard. */
    public static byte[] decompressMessage(byte[] data) {
        return decompressMessage(data, 1 << 20);
    }

    /**
     * Decompress a framed chat message (hostile input: validated, capped,
     * CRC-verified like gzipDecompress).
     *
     * @param maxOutputBytes zip-bomb guard (1 MiB default in the no-arg
     *   overload — raise it if your protocol allows larger plaintexts)
     */
    public static byte[] decompressMessage(byte[] data, int maxOutputBytes) {
        if (data.length < 6)
            throw corrupt("message frame too short"); // 6 = empty raw frame
        if ((data[0] & 0xff) != MSG_MAGIC)
            throw corrupt("not a compressed message frame");
        final int dictId = data[1] & 0xff;
        byte[] dict = null;
        if (dictId == DICT_ID_CHAT_V1) {
            dict = CHAT_DICTIONARY;
        }
        else if (dictId == DICT_ID_RAW) {
            byte[] out = Arrays.copyOfRange(data, 2, data.length - 4);
            if (out.length > maxOutputBytes)
                throw corrupt("decompressed size exceeds limit (" + maxOutputBytes + " bytes)");
            final int e = data.length - 4;
            final int c = (data[e] & 0xff) | (data[e + 1] & 0xff) << 8
                    | (data[e + 2] & 0xff) << 16 | (data[e + 3] & 0xff) << 24;
            if (c != crc32(out))
                throw corrupt("CRC32 mismatch");
            return out;
        }
        else if (dictId != DICT_ID_NONE) {
            throw corrupt("unknown dictionary id " + dictId);
        }
        final int end = data.length - 4;
        final BitReader br = new BitReader(data, 2, end);
        final long sizeHint = Math.min((long) maxOutputBytes, (long) (end - 2) * 1032 + 64);
        final byte[] out = new Inflater(br, maxOutputBytes, sizeHint, dict).run();
        br.alignToByte();
        if (br.bitsRemaining() != 0)
            throw corrupt("trailing data after message");
        final int crc = (data[end] & 0xff) | (data[end + 1] & 0xff) << 8
                | (data[end + 2] & 0xff) << 16 | (data[end + 3] & 0xff) << 24;
        if (crc != crc32(out))
            throw corrupt("CRC32 mismatch");
        return out;
    }
}
