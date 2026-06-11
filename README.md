# VoidSqueeze.java — pure-Java DEFLATE/gzip codec

One source file, zero dependencies beyond `java.base` no jars, no native code, no
`java.util.zip` in the codec itself the JDK's zlib appears **only** in the
test suite, as an independent reference implementation.

## Benchmark Showcase
see Bench results.md for complete results.

==text 8 MB==
VoidSqueeze  L1    167.0 MB/s
zlib  L1    201.0 MB/s

==binary 8 MB==
VoidSqueeze  L1    282.0 MB/s
zlib  L1    224.0 MB/s

===compression results===
83B ->   35B   compress  320619 ops/s   decompress   485801 ops/s
256B ->  133B   compress  177011 ops/s   decompress   105206 ops/s

## Wire compatibility

The port is **byte exact**: same input + same level produces the identical
gzip stream / message frame as Void-Squeeze.js, verified at levels 9 and 10 in
the interop check. Anything compressed by either implementation decodes in
the other and in system gzip / any RFC 1952 tool.

The chat dictionary is byte identical to the JS artifact
(2393 bytes, CRC32 `0x3067ED03` pinned in the tests).

## API (mirrors Void-Squeeze.js)

| Void-Squeeze.js                  | VoidSqueeze.java                          |
|----------------------------------|------------------------------------------------|
| `gzipCompress(data, level?)`     | `VoidSqueeze.gzipCompress(byte[], int)` (+ no-level overload, default 6) |
| `gzipDecompress(data, max?)`     | `VoidSqueeze.gzipDecompress(byte[], int)` (+ overload, default 256 MiB)  |
| `compressSmart(data, level?)`    | `VoidSqueeze.compressSmart(byte[], int)` → `SmartResult { compressed, data }` |
| `isLikelyPrecompressed(b)`       | `VoidSqueeze.isLikelyPrecompressed(byte[])`       |
| `compressMessage(data, level?)`  | `VoidSqueeze.compressMessage(byte[], int)` (default 9)  |
| `decompressMessage(data, max?)`  | `VoidSqueeze.decompressMessage(byte[], int)` (default 1 MiB) |
| `crc32(data)`                    | `VoidSqueeze.crc32(byte[])` (returns the 32-bit pattern as a Java `int`) |
| `CHAT_DICTIONARY`                | `VoidSqueeze.chatDictionary()` (returns a copy)   |
| `CorruptDataError`               | `VoidSqueeze.CorruptDataException` (unchecked)    |

Differences from the Void Squeeze original:

- **Thread-safe.** The reusable compressor scratch lives in a
  `ThreadLocal`, so all public methods may be called concurrently
  (the JS original relies on JS being single-threaded).
- `crc32` returns a signed `int` carrying the same 32-bit pattern;
  compare with `==`, don't expect a non-negative number.
- **JVM-native optimizations** (output stays byte-identical — these change
  how bytes are read/written, never what the codec decides): `VarHandle`
  little-endian `long`/`int` loads in the CRC, hashes, and bit I/O;
  `Arrays.mismatch` (vectorized intrinsic) for LZ77 match extension; a
  56-bit inflate bit buffer with one branchless refill per token
  (libdeflate-style). Requires **JDK 9+** (still java.base only).
  Measured result: inflate matches or beats the JDK's native zlib on all
  benchmark corpora (`java -cp out Bench`).

## Build & test

```sh
javac -encoding UTF-8 -d out VoidSqueeze.java CompressTest.java
java -cp out CompressTest        # 2771 assertions; exits non-zero on failure
```

`-encoding UTF-8` matters: the chat dictionary literal contains emoji.

The suite cross-verifies every level against `java.util.zip` in both
directions (including preset dictionary mode), fuzzes structured random
buffers, flips bits, truncates at every byte offset, and confirms the
zip-bomb caps hold a port of test.js, plus pinned dictionary
length/CRC.

## Security model

Identical to Void-Squeeze.js: decompression treats input as hostile
(`maxOutputBytes` cap, validated Huffman trees, bounds checked
back references, CRC32 + length + trailing garbage checks; malformed input
throws `CorruptDataException`, never reads out of bounds, never loops
forever). CRC32 is integrity, not authentication authenticity must come
from the seal/signature layer around this one.
