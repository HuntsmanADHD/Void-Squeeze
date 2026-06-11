/*
 * Benchmark for VoidSqueeze.java — the Java counterpart of bench.js /
 * bench-small.js. java.util.zip (the JDK's native zlib) is the comparison
 * baseline; nothing here ships.
 *
 * Usage:
 *   java -cp out Bench                 # built-in corpora (text/binary/random)
 *   java -cp out Bench file1 [file2..] # benchmark your own files
 *
 * Methodology: each measurement does WARMUP untimed runs first (HotSpot
 * compiles the hot paths during these — skipping warmup measures the
 * interpreter, not the codec), then takes the BEST of RUNS timed runs
 * (best-of filters out GC pauses and scheduler noise; it approximates the
 * codec's true cost). Sizes are also sanity-printed so ratio claims are
 * inspectable.
 */
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.Arrays;
import java.util.function.Supplier;

public final class Bench {
    static final int WARMUP = 5;
    static final int RUNS = 7;

    // Best-of-N wall time for one operation, in seconds.
    static double time(Runnable op) {
        for (int i = 0; i < WARMUP; i++)
            op.run();
        double best = Double.MAX_VALUE;
        for (int i = 0; i < RUNS; i++) {
            long t0 = System.nanoTime();
            op.run();
            double dt = (System.nanoTime() - t0) / 1e9;
            if (dt < best)
                best = dt;
        }
        return best;
    }

    static String mbs(int bytes, double sec) {
        return String.format("%7.1f MB/s", bytes / 1e6 / sec);
    }

    // --- java.util.zip baseline ---------------------------------------------

    static byte[] zlibGzip(byte[] data, int level) {
        try {
            ByteArrayOutputStream bo = new ByteArrayOutputStream();
            java.util.zip.GZIPOutputStream g = new java.util.zip.GZIPOutputStream(bo) {
                { def.setLevel(level); }
            };
            g.write(data);
            g.close();
            return bo.toByteArray();
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    static byte[] zlibGunzip(byte[] gz) {
        try {
            java.util.zip.GZIPInputStream g = new java.util.zip.GZIPInputStream(
                    new java.io.ByteArrayInputStream(gz));
            ByteArrayOutputStream bo = new ByteArrayOutputStream();
            byte[] tmp = new byte[65536];
            int k;
            while ((k = g.read(tmp)) > 0)
                bo.write(tmp, 0, k);
            return bo.toByteArray();
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    // --- built-in corpora -----------------------------------------------------

    static byte[] textCorpus(int n) {
        String[] words = ("the quick brown fox jumps over lazy dog message channel "
                + "relay onion encrypt sign verify community void chat user file "
                + "image compress secure audit").split(" ");
        int s = 7;
        StringBuilder b = new StringBuilder();
        while (b.length() < n) {
            s ^= s << 13; s ^= s >>> 17; s ^= s << 5;
            b.append(words[Math.floorMod(s, words.length)]);
            b.append(Math.floorMod(s, 13) == 0 ? ".\n" : " ");
        }
        return b.substring(0, n).getBytes(StandardCharsets.UTF_8);
    }

    static byte[] binaryCorpus(int n) {
        byte[] b = new byte[n];
        int s = 12345;
        for (int i = 0; i < n; i++) {
            s ^= s << 13; s ^= s >>> 17; s ^= s << 5;
            b[i] = (i % 7 == 0) ? (byte) s : (byte) (i & 0xff);
        }
        return b;
    }

    static byte[] randomCorpus(int n) {
        byte[] b = new byte[n];
        int s = 99;
        for (int i = 0; i < n; i++) {
            s ^= s << 13; s ^= s >>> 17; s ^= s << 5;
            b[i] = (byte) s;
        }
        return b;
    }

    static void benchCorpus(String name, byte[] data) {
        System.out.println("\n=== " + name + " (" + data.length + " bytes) ===");
        System.out.println("--- compress ---");
        int[] levels = { 1, 6, 9, 10 };
        for (int level : levels) {
            final int lv = level;
            byte[] out = VoidSqueeze.gzipCompress(data, lv);
            double t = time(() -> VoidSqueeze.gzipCompress(data, lv));
            System.out.printf("  ours  L%-2d %s  -> %8d bytes (%.4f)%n",
                    lv, mbs(data.length, t), out.length, (double) out.length / Math.max(1, data.length));
        }
        for (int level : new int[] { 1, 6, 9 }) {
            final int lv = level;
            byte[] out = zlibGzip(data, lv);
            double t = time(() -> zlibGzip(data, lv));
            System.out.printf("  zlib  L%-2d %s  -> %8d bytes (%.4f)%n",
                    lv, mbs(data.length, t), out.length, (double) out.length / Math.max(1, data.length));
        }
        System.out.println("--- decompress (input = ours L6) ---");
        byte[] gz = VoidSqueeze.gzipCompress(data, 6);
        double t1 = time(() -> VoidSqueeze.gzipDecompress(gz));
        double t2 = time(() -> zlibGunzip(gz));
        System.out.printf("  ours      %s%n", mbs(data.length, t1));
        System.out.printf("  zlib      %s%n", mbs(data.length, t2));
        // verify while we're here — a fast wrong answer is worthless
        if (!Arrays.equals(VoidSqueeze.gzipDecompress(gz), data))
            throw new IllegalStateException("roundtrip mismatch on " + name);
    }

    // ops/sec for chat-sized payloads (the compressMessage hot path).
    static void benchSmall() {
        System.out.println("\n=== small messages (compressMessage, ops/sec) ===");
        String json = "{\"type\":\"message\",\"channelId\":\"x9\",\"ts\":176,"
                + "\"body\":\"see you tomorrow, good night!\"}";
        byte[][] payloads = {
            json.getBytes(StandardCharsets.UTF_8),
            textCorpus(256),
            textCorpus(1024),
            textCorpus(4096),
        };
        for (byte[] p : payloads) {
            byte[] frame = VoidSqueeze.compressMessage(p, 9);
            // time a batch so per-call overhead dominates the clock read
            final int N = 2000;
            double tc = time(() -> {
                for (int i = 0; i < N; i++)
                    VoidSqueeze.compressMessage(p, 9);
            });
            double td = time(() -> {
                for (int i = 0; i < N; i++)
                    VoidSqueeze.decompressMessage(frame);
            });
            System.out.printf("  %5dB -> %4dB   compress %7.0f ops/s   decompress %8.0f ops/s%n",
                    p.length, frame.length, N / tc, N / td);
        }
    }

    public static void main(String[] args) throws Exception {
        System.out.println("JVM: " + System.getProperty("java.vm.name") + " "
                + System.getProperty("java.version"));
        if (args.length > 0) {
            for (String path : args) {
                byte[] data = Files.readAllBytes(Paths.get(path));
                benchCorpus(path, data);
            }
        } else {
            benchCorpus("text 8 MB", textCorpus(8_000_000));
            benchCorpus("binary 8 MB", binaryCorpus(8_000_000));
            benchCorpus("random 4 MB (incompressible)", randomCorpus(4_000_000));
        }
        benchSmall();
    }
}
