javac -encoding UTF-8 -d out VoidSqueeze.java CompressTest.java
java -cp out Bench
JVM: OpenJDK 64-Bit Server VM 26.0.1

=== text 8 MB (8000000 bytes) ===
--- compress ---
  ours  L1    167.0 MB/s  ->  1834925 bytes (0.2294)
  ours  L6     26.4 MB/s  ->  1413000 bytes (0.1766)
  ours  L9     12.0 MB/s  ->  1382172 bytes (0.1728)
  ours  L10     2.0 MB/s  ->  1330096 bytes (0.1663)
  zlib  L1    201.0 MB/s  ->  1972596 bytes (0.2466)
  zlib  L6     36.9 MB/s  ->  1413967 bytes (0.1767)
  zlib  L9     12.0 MB/s  ->  1382955 bytes (0.1729)
--- decompress (input = ours L6) ---
  ours        573.7 MB/s
  zlib        569.5 MB/s

=== binary 8 MB (8000000 bytes) ===
--- compress ---
  ours  L1    282.0 MB/s  ->  8002463 bytes (1.0003)
  ours  L6    233.0 MB/s  ->  8002463 bytes (1.0003)
  ours  L9    232.4 MB/s  ->  8002463 bytes (1.0003)
  ours  L10    10.1 MB/s  ->  2805529 bytes (0.3507)
  zlib  L1    224.0 MB/s  ->  2904295 bytes (0.3630)
  zlib  L6     21.2 MB/s  ->  2812706 bytes (0.3516)
  zlib  L9     20.8 MB/s  ->  2812656 bytes (0.3516)
--- decompress (input = ours L6) ---
  ours       1773.5 MB/s
  zlib       1838.5 MB/s

=== random 4 MB (incompressible) (4000000 bytes) ===
--- compress ---
  ours  L1    280.7 MB/s  ->  4001243 bytes (1.0003)
  ours  L6    231.2 MB/s  ->  4001243 bytes (1.0003)
  ours  L9    233.3 MB/s  ->  4001243 bytes (1.0003)
  ours  L10    37.5 MB/s  ->  4001243 bytes (1.0003)
  zlib  L1     78.9 MB/s  ->  4001238 bytes (1.0003)
  zlib  L6     75.0 MB/s  ->  4001243 bytes (1.0003)
  zlib  L9     74.5 MB/s  ->  4001243 bytes (1.0003)
--- decompress (input = ours L6) ---
  ours       1900.8 MB/s
  zlib       1913.8 MB/s

=== small messages (compressMessage, ops/sec) ===
     83B ->   35B   compress  320619 ops/s   decompress   485801 ops/s
    256B ->  133B   compress  177011 ops/s   decompress   105206 ops/s
   1024B ->  328B   compress   84766 ops/s   decompress    44861 ops/s
   4096B ->  998B   compress   20347 ops/s   decompress    15692 ops/s
