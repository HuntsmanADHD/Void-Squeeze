/*
 * Cross-language interop check, driven by interop.mjs (phase 1 writes JS
 * outputs, this verifies + writes Java outputs, phase 2 verifies in JS).
 * Not part of the shipping codec.
 */
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.Arrays;

public final class InteropCheck {
    public static void main(String[] args) throws Exception {
        byte[] in = Files.readAllBytes(Paths.get("/tmp/interop_in.bin"));
        byte[] jsGz = Files.readAllBytes(Paths.get("/tmp/interop_js.gz"));
        byte[] jsMsg = Files.readAllBytes(Paths.get("/tmp/interop_js.msg"));

        if (!Arrays.equals(VoidSqueeze.gzipDecompress(jsGz), in)) {
            System.err.println("FAIL: Java cannot decode JS gzip");
            System.exit(1);
        }
        if (!Arrays.equals(VoidSqueeze.decompressMessage(jsMsg, 1 << 22), in)) {
            System.err.println("FAIL: Java cannot decode JS message frame");
            System.exit(1);
        }
        // Same input, same levels as the JS side wrote.
        Files.write(Paths.get("/tmp/interop_java.gz"), VoidSqueeze.gzipCompress(in, 9));
        Files.write(Paths.get("/tmp/interop_java.msg"), VoidSqueeze.compressMessage(in, 9));
        Files.write(Paths.get("/tmp/interop_java10.gz"), VoidSqueeze.gzipCompress(in, 10));
        System.out.println("JAVA: decoded JS gzip + msg OK; wrote Java outputs");
    }
}
