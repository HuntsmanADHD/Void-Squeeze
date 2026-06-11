# Void-Squeeze.js — zero-dependency, pure-JavaScript DEFLATE/gzip for Void Chat

A complete gzip compressor/decompressor in **one JavaScript file with zero
imports**. No npm packages, no native bindings, no WASM, no
`CompressionStream`. Every instruction that touches your data is in
`Void-Squeeze.js` (~1100 lines), readable top to bottom.

## Why this exists

Void Chat's threat model treats the dependency chain as hostile. Compression
libraries are a classic supply chain target (the xz-utils backdoor lived in a
compression library's build artifacts). This module eliminates that surface:
the audited source *is* the shipped code.

## Why standard gzip instead of a custom format

Auditability cuts both ways you audit the code, but you also want to verify
the code's *behavior* against something you didn't write. Using RFC 1951/1952
(DEFLATE/gzip) means:

- The test suite cross verifies every compressed stream against **two
  independent implementations** (node:zlib and system gzip) in both
  directions. A custom format can only test itself.
- Any future client (web, mobile, relay side tooling) can decode with a
  stock inflater.
- The format has 30 years of public cryptanalysis grade scrutiny.

## API

```js
import {
  compressMessage, decompressMessage,   // chat messages (preset dictionary)
  compressSmart, gzipCompress, gzipDecompress, // files (standard gzip)
} from './Void-Squeeze.js';

// Chat messages: preset-dictionary path. Both sides share a built-in,
// versioned dictionary of common chat content, so even a 20-byte message
// compresses. Always compress BEFORE encrypting — ciphertext is random.
const framed = compressMessage(plaintextBytes);        // level 9 default
const plain = decompressMessage(framed, 1 << 20);      // hostile-input safe

// Files/images: standard gzip path.
const { compressed, data } = compressSmart(fileBytes, 10); // 10 = optimal parse
// carry `compressed` as a flag in the envelope, then seal `data`
const original = gzipDecompress(data, 64 * 1024 * 1024); // 64 MiB cap
```

### Why messages get their own path

A bare gzip stream pays 18 bytes of framing and starts with an empty match
window — typical chat messages barely compress, and tiny ones grow. The
message path uses DEFLATE's preset-dictionary mechanism (RFC 1950 §2.3
semantics, verified against zlib's `dictionary` option) with a built-in
frequency-ordered dictionary of chat content (JSON envelope keys, URLs,
common phrases, emoji) and a 6-byte frame. ~85,000 compressions/sec
because the dictionary's hash chains are built once and reused (priming
costs zero per message).

Honest expectations, measured: content that overlaps the dictionary
(JSON envelopes, common English) compresses 2-3x (156 B envelope → 69 B);
English that misses the dictionary still gains 13-15% from partial
matches; non-Latin scripts and base58 key material gain 3-25% (mostly
Huffman coding); true gibberish gains nothing. The frame falls back to a
raw mode (dictionary id 2) when deflate doesn't pay, so the worst case is
exactly plaintext + 6 bytes — a message can never bloat. Every measured
case beats the plain-gzip path.

The dictionary is a **versioned wire artifact** (frame byte 1 = dictionary
id). Never edit `CHAT_DICT_TEXT` in place — ship a new id alongside the
old one, or old clients can't decode new messages. The v1 dictionary is a
hand-built first cut; a v2 trained on real (locally collected, consenting)
message corpora would close most of the off-dictionary gap and can ship
side-by-side under a new id.

## Security properties (decompression assumes a hostile peer)

- **Zip-bomb guard**: `maxOutputBytes` (default 256 MiB) is enforced during
  inflation — a 10 GB bomb is rejected after producing at most the cap.
- **Full validation**: Huffman trees (over-subscription), back-reference
  distances, block types, header fields, lengths. Malformed input throws
  `CorruptDataError`; it cannot read out of bounds or loop forever.
- **Integrity**: CRC32 and length verified; trailing garbage rejected.
- **No metadata leaks on compress**: gzip MTIME is always zero (timestamps
  are a fingerprinting surface), no filename, OS byte 255 (unknown).
- Tested against 300 random bit-flips, truncation at *every* byte offset,
  and 200 fuzzed buffers — see `test.js`.

## Performance (Node 25, x86-64)

Ratios on real Void Chat data (source tarball / production JS bundle):

| level | ratio (src tar) | speed | use for |
|---|---|---|---|
| 1 | 0.256 | 55–150 MB/s | huge files, weak devices |
| 6 (default) | 0.232 | 16–60 MB/s | general |
| 9 | 0.231 | 13–28 MB/s | small payloads |
| **10 (optimal parse)** | **0.226** | 0.8–7 MB/s | file/image attachments |

The match finder uses dual hash tables (libdeflate's design): a 4-byte
hash for the chain walk — candidates share a 4-byte prefix, so the chain
budget is spent on good candidates — plus a single-entry 3-byte probe for
length-3 matches. At level 6 this compresses ~30% faster than pako with
smaller output; at level 9, ~43% faster.

Reference points at level 6: ratio is at parity with pako (the zlib JS
port) while compressing ~10–20% faster than it, and **level 10 produces
smaller output than native zlib -9** (2–3% smaller) — over Tor, bytes on
the wire are the scarce resource. **Decompression (160–590 MB/s on
compressible data, 1.6 GB/s stored) is faster than both pako (+20–25%)
and fflate (+5–12%) on real corpora** — and unlike fflate, every stream's
CRC32 is verified (fflate silently accepts corrupted data; we tested).
The inflate hot loop uses libdeflate-style packed decode tables (one
lookup yields kind+base+extra-bits), bounds-check-free refills away from
the buffer tail, pattern-doubling bulk copies for overlapping references,
and slicing-by-8 CRC (~1.4 GB/s). Small-message throughput (the chat hot
path): ~71,000 compressions / ~116,000 decompressions per second at
256 B, faster than both pako and fflate, thanks to reusable scratch state
(no per-call allocation/zeroing).

Level 10 records the longest match at every position, then solves a
shortest-path problem over the file with real Huffman bit costs as edge
weights, iterating cost model ↔ parse for three rounds (a simplified
zopfli). It is intentionally slow; cap attachment sizes accordingly or
drop to level 9 above ~8 MiB (it does so automatically).

Run `node bench.js [file…]` / `node bench-vs.js [file…]` (vs pako/fflate)
/ `node bench-small.js` to reproduce; `node test.js` for the suite
(2,770 assertions).

## Design (for auditors)

Standard DEFLATE, implemented from the RFCs:

1. **LZ77** — 32 KiB sliding window, hash-chain candidate lookup, lazy
   matching, zlib's empirically tuned per-level search budgets. Chain
   entries are byte-verified, so hash collisions can never corrupt output.
2. **Block encoding** — tokens are buffered (64 Ki per block), then the
   encoder computes the exact bit cost of stored / fixed-Huffman /
   dynamic-Huffman representations and emits the cheapest. Huffman code
   lengths are limited to 15 bits by frequency-halving retry; canonical
   code assignment per RFC 1951 §3.2.2.
3. **Inflate** — canonical decode with a 9-bit one-lookup fast table and a
   bit-at-a-time fallback (Mark Adler's `puff` algorithm), hot loop holds
   all state in locals.

Invariants are commented at the point they're relied on (bit-buffer bounds
under JS 32-bit coercion, output-capacity slack, overlap-copy semantics).
