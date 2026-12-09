# Vidsrc - A stream scraper

A single-file Node.js reconnaissance script that walks the full `vidsrc.sh` delivery chain for a movie, defeats the site's slider CAPTCHA, and decrypts the ChaCha20-encrypted stream URL payload — including recovering the decryption key out of the site's own WebAssembly module when the API does not hand one over.

It is written as a debug harness (`debugCompare()` runs on import), not a library. Hardcoded to `tt1300854` so that runs are reproducible while reverse-engineering. Prints the decrypted URL to stdout.

---

## Table of contents

- [What this actually does](#what-this-actually-does)
- [Pipeline](#pipeline)
- [Requirements](#requirements)
- [Quick start](#quick-start)
- [Stage 1 — Source resolution](#stage-1--source-resolution)
- [Stage 2 — Landing page and CFG extraction](#stage-2--landing-page-and-cfg-extraction)
- [Stage 3 — Player page and CONFIG extraction](#stage-3--player-page-and-config-extraction)
- [Stage 4 — CAPTCHA and token acquisition](#stage-4--captcha-and-token-acquisition)
  - [Cookie handling](#cookie-handling)
  - [Image loading and normalization](#image-loading-and-normalization)
  - [Template matching](#template-matching)
  - [Challenge solve and verification](#challenge-solve-and-verification)
- [Stage 5 — Stream API call](#stage-5--stream-api-call)
- [Stage 6 — Decryption](#stage-6--decryption)
  - [Ciphertext layout](#ciphertext-layout)
  - [Key sources, in order](#key-sources-in-order)
  - [Key candidate decoding](#key-candidate-decoding)
- [The crypto](#the-crypto)
  - [ChaCha20 implementation](#chacha20-implementation)
  - [LEB128 readers](#leb128-readers)
- [WASM key recovery](#wasm-key-recovery)
  - [Bytecode pattern scan](#bytecode-pattern-scan)
  - [Data section parsing](#data-section-parsing)
  - [Key assembly and fallback ladder](#key-assembly-and-fallback-ladder)
- [Output](#output)
- [Changing targets](#changing-targets)
- [Debugging](#debugging)
- [Known rough edges](#known-rough-edges)
- [Suggested module layout](#suggested-module-layout)
- [Legal](#legal)

---

## What this actually does

`vidsrc.sh` is a streaming aggregator. The chain it protects is roughly:

1. An ID lookup returns a landing page URL.
2. The landing page embeds a config blob that names a player page.
3. The player page embeds a config blob containing either a ready-made `apiToken` or the details of a slider CAPTCHA that must be solved to mint one.
4. The token authorizes a stream API call.
5. The API returns a base64 blob: 12-byte nonce followed by ChaCha20 ciphertext, plus a `wasm_url`.
6. The decryption key is either present in the JSON metadata or must be reconstructed from the WASM module — two 32-byte blocks in the module's data section are XORed together to form the key.

This script does all six steps end to end. Every layer here is a deliberate friction point: the CAPTCHA blocks dumb loops, the WASM indirection means the key isn't a static constant, and the base64+nonce layout means you can't just read the URLs off the wire.

Note the honest framing: nothing here is a cryptographic break. ChaCha20 is used correctly. The "attack" is that the key material is shipped to the client inside the WASM module and the module's own bytecode tells you exactly which two blocks to combine.

## Pipeline

```mermaid
flowchart TD
    A[vs_src.php lookup] --> B[landing page]
    B --> C[parse window.CFG]
    C --> D[fetch playerUrl]
    D --> E[parse window.CONFIG]
    E --> F{apiToken present?}
    F -- yes --> H
    F -- no --> G[solve slider CAPTCHA]
    G --> H[stream API call with token]
    H --> I[base64 decode: nonce + ciphertext]
    I --> J{key in metadata?}
    J -- yes --> K[decrypt]
    J -- no --> L[fetch WASM]
    L --> M[scan bytecode for key offsets]
    M --> N[parse data section into 32-byte blocks]
    N --> O[XOR blocks at scanned offsets]
    O --> K
    K --> P[validate ^https?://]
    P --> Q[print URL]
```

## Requirements

- Node.js 18 or newer (relies on global `fetch`, and on `Headers.prototype.getSetCookie` where available).
- `sharp` for image decoding. It is `require`d lazily inside `loadImagePixels`, so it is only needed when a CAPTCHA actually has to be solved.

```bash
npm install sharp
```

No other dependencies. `Buffer` and `Uint8Array` are enough for everything else.

## Quick start

```bash
node scraper.js
```

There is no CLI, no argument parsing, no config file. It runs one target and exits non-zero on failure (`process.exitCode = 1`). Success looks like this:

```
CAPTCHA verify result: {"success":true,"apiToken":"..."}
Decrypted URL:
 https://...
```

## Stage 1 — Source resolution

```js
GET https://vidsrc.sh/vs_src.php?type=movie&id=tt1300854
Referer: https://vidsrc.sh/
```

The JSON body carries a `src` field: the landing page URL. Missing `src` is a hard error. `type` is the only knob here — `tv` would need a season/episode parameter, which this script does not implement.

## Stage 2 — Landing page and CFG extraction

The landing page HTML is fetched with the landing URL as `Referer`, then scanned for:

```js
/window\.CFG\s*=\s*(\{[\s\S]*?\});/
```

The captured group is `JSON.parse`d. `CFG.playerUrl` is the path of the player page, joined onto the landing page's origin. The non-greedy `[\s\S]*?` stops at the first `};`, which is fine for a flat config object but would break on a nested `};` inside a string.

## Stage 3 — Player page and CONFIG extraction

Same pattern, different blob:

```js
/window\.CONFIG\s*=\s*(\{.*?\});/s
```

The `s` flag lets the match span newlines. Parsed result is `config`, which is where `apiToken`, `cstCaptcha`, `cstApi`, and `playerUrl` live. `origin` from stage 2 is carried forward and used to build absolute CAPTCHA URLs and as the `Referer` for the stream API.

## Stage 4 — CAPTCHA and token acquisition

Skipped entirely when `config.apiToken` is already set. Otherwise `solveSliderCaptcha` runs and its token is written back into `config.apiToken`. A null return (no `cstCaptcha`/`cstApi` in config) also ends the run with "API token was missing after CAPTCHA solve".

### Cookie handling

`CookieJar` is a `Map` of name → value, updated from every response via `headers.getSetCookie()` when available, falling back to splitting a raw `set-cookie` header on `,(?=[^;,]+=)`. The lookahead keeps the split from firing on the comma inside `Expires=Wed, 21 Oct...`. It emits a single `Cookie:` header string.

Scope: this is a per-run jar with no domain, path, expiry, or `Secure`/`HttpOnly` handling. It will happily send a cookie to any host the script talks to. Fine for one origin, wrong for anything broader.

### Image loading and normalization

`loadImagePixels` fetches the background and the puzzle piece, updates the jar, then pushes both through `sharp`:

```js
sharp(buffer).removeAlpha().greyscale().raw().toBuffer({ resolveWithObject: true })
```

Result is 8-bit single-channel `Uint8Array` plus width and height. Greyscale is deliberate — matching runs on luminance alone, which is cheaper and sidesteps channel-order questions.

### Template matching

`matchTemplate` is a normalized cross-correlation (NCC) search over every valid `(x, y)` placement, sampling every second pixel in both axes (`px += 2`, `py += 2`) with `stripY = 0`.

Two passes per placement: one to compute the means, one to accumulate covariance and both variances. The score is

```
covariance / sqrt(pieceVariance * bgVariance + 1e-12)
```

and the best-scoring `x` is returned along with the score. NCC is chosen over sum-of-squared-differences because it is invariant to brightness and contrast offset, which matters when the piece is rendered over a differently-lit background. The `1e-12` epsilon guards a divide-by-zero on flat regions.

Only `x` is used — the piece's vertical position is assumed constant, which is true for a horizontal slider.

Before matching, the piece is cropped by 3 pixels on every side (`const crop = 3`) to drop the piece's border/shadow, and `crop` is added back onto the winning `x` afterwards. Sampling step 2 also means `x` resolution is 2px, and nothing sub-pixel refines it.

### Challenge solve and verification

`create` action on `cstApi` with `type=slide` returns JSON with `id`, `bg`, `piece`, and optionally `y`. All three of `id`, `bg`, `piece` are required.

Then:

1. Sleep `1200 + random(0..699)` ms. The delay exists because the backend records challenge creation time and rejects instant solves as `too_fast`.
2. `POST` `action=verify` with `id`, `x`, `y` form-encoded. `x` is the match plus crop plus `jitter` — `jitter` is currently a hardcoded `0`.
3. Parse the response. Token is pulled from the first present of `apiToken`, `token`, `api_token`, `captchaToken`, `ticket`.
4. On `success` plus a token, return.

`too_fast` handling: if `result.error === 'too_fast'` and fewer than two attempts have been made, sleep `max(1, retry_after || 128) + 2` seconds and recurse with a fresh challenge. The default of 128 is the site's own lockout window. Any other `retry_after` triggers a plain wait and the loop continues — but the `for` loop is `attempt < 1`, so in practice a non-`too_fast` failure with `retry_after` just falls through to the throw.

Every verify response body is logged verbatim to the console. Keep that when debugging; the site's error strings are the fastest way to tell "wrong x" from "already used" from "locked".

## Stage 5 — Stream API call

```js
GET https://data.vidsrc.sh/api.php?type=movie&imdb=tt1300854&stream_urls&api_token=<token>
Referer: <origin>/
```

`stream_urls` is a bare flag, no value. Response is JSON; `data.stream_urls` is the base64 blob and `vs.wasm_url` the module URL. Both are checked for presence before use.

`apiToken` is `encodeURIComponent`d. The token is a bearer-style credential — no expiry handling, no refresh, one shot per run.

## Stage 6 — Decryption

### Ciphertext layout

```js
const nonce = ciphertext.slice(0, 12);
const plaintext = ciphertext.slice(12);
```

First 12 bytes are the nonce, the rest is keystream-XORed plaintext. Fewer than 12 bytes throws. The nonce is used as-is, so there is no nonce derivation step to reproduce.

`decryptStreamUrls` walks the plaintext in 64-byte blocks, deriving a fresh ChaCha20 block per counter value and XORing in place. `plaintext` is a `slice` of the caller's buffer, so the mutation does not corrupt the original. Block length is clamped with `Math.min(64, ...)` for the tail.

### Key sources, in order

`decryptLiveStreamUrls` tries, in sequence, stopping at the first candidate whose output starts with `http://` or `https://`:

1. **Nine metadata paths**, in order: `key`, `decryption_key`, `decryptionKey`, then the same three under `vs`, then the same three under `data`.
2. **Bytecode-derived offsets** — `findChaChaKeyOffsets` gives two memory offsets, those offsets index into the parsed data blocks, the two blocks are XORed. Wrapped in `try/catch` because the scan throws when it finds nothing.
3. **Every data block as a raw key**, one at a time.
4. **Zero block XOR** against offsets `512, 768, 2944, 3456, 3584, 3840`.
5. **All ordered block pairs**, XORed. O(n²) and by far the most expensive step, but it is the last resort and it is what makes the script survive layout changes that break the heuristics above.

Each candidate costs one full decrypt plus one regex test, so a failure is cheap and unambiguous.

### Key candidate decoding

`decodeKeyCandidate` accepts a 64-character hex string, or base64 that decodes to exactly 32 bytes. Anything else — wrong length, non-string, empty, decode error — returns null and the candidate is skipped silently.

## The crypto

### ChaCha20 implementation

Standard construction:

- State words 0–3 are the ASCII constants `expand 32-byte k` (`0x61707865 0x3320646e 0x79622d32 0x6b206574`, little-endian: 1634760805, 857760878, 2036477234, 1797285236).
- Words 4–11 are the key, read little-endian.
- Word 12 is the block counter, words 13–15 the nonce.
- Ten double rounds: four column quarter-rounds, four diagonal.
- Output is `working[i] + state[i]`, i.e. the usual feed-forward, serialized little-endian into 64 bytes.

`chacha20QuarterRound` is the standard add/xor/rotate sequence with rotate amounts 16, 12, 8, 7. All arithmetic is forced through `>>> 0` to keep 32-bit unsigned semantics in JS. Rotations are written as `x << n | x >>> (32 - n)`.

Counter is 32-bit and starts at 0, capping a single stream at 256 GB — irrelevant here.

### LEB128 readers

Three variants because the WASM format needs all three:

- `readUnsignedLEB128(bytes, state)` — advances a `{offset}` state object, masks `0x7f`, shifts 7 per byte, returns `>>> 0`.
- `readSignedLEB128(bytes, offset)` — same loop but sign-extends: if fewer than 32 bits were consumed and bit `0x40` is set on the final byte, OR in `-(1 << shift)`. Returns `{value, offset}` and coerces to int32.
- `readLEB128(bytes, offset)` — the offset-returning unsigned form used for sizes and alignments.

All three throw on truncation.

## WASM key recovery

### Bytecode pattern scan

`findChaChaKeyOffsets` walks the module one byte at a time looking for this opcode shape:

```
0x41 <sleb 0>       i32.const 0
0x28 <uleb> <uleb>  i32.load align=N offset=OFFSET_A
0x41 <sleb>         i32.const N
0x28 <uleb> <uleb>  i32.load align=N offset=OFFSET_B
0x73                i32.xor
```

That is the compiled form of `key[i] = a[i] ^ b[i]`. It returns `{first: OFFSET_A, second: OFFSET_B}`.

The `firstConst.value !== 0` guard combined with returning `first: firstConst.value` is slightly odd — the first constant is required to be 0, so `first` is always 0 and the real address comes from the first `i32.load`'s offset operand. The second constant is unconstrained.

### Data section parsing

`readWasmDataBlocks` validates the `\0asm` magic and walks sections. For section id 11 (Data) it reads the segment count, then per segment requires flags `0` (active, memory 0) and the offset expression shape `0x41 <uleb> 0x0b` (i32.const, end). The payload is sliced out and, when at least 32 bytes, chopped into consecutive 32-byte blocks — each recorded with the segment's memory offset. Sub-32-byte tails are dropped.

Any deviation from that shape throws: non-zero flags, wrong opcodes, a segment running past its section.

### Key assembly and fallback ladder

`xorKeys` combines the two blocks. The scan and the parse are independent: the scan reads the code section, the parse reads the data section, and the memory offsets bridge them. Only if both resolve to actual blocks does step 2 of the ladder run.

If the scan throws — or the offsets point at nothing — control falls through to raw-block, then zero-block, then all-pairs. That ladder is why the script keeps working when the module gets recompiled and offsets move: the bytecode heuristic breaks, the brute force still finds the pair.

The final error reports the block count, which is your signal to go look at whether the module changed shape entirely.

## Output

```
CAPTCHA verify result: {...}
Decrypted URL:
 <plaintext>
```

Failures print `error.message` and set exit code 1.

## Changing targets

All hardcoded, all in `debugCompare()`:

| What | Where |
| --- | --- |
| IMDb id | `vs_src.php?...&id=tt1300854` and `api.php?...&imdb=tt1300854` — must be changed in both |
| Media type | `type=movie` in both, plus the `tv` parameter set if you switch |
| Referers | `https://vidsrc.sh/`, `<origin>/` |
| User-Agent | The literal string repeated in five functions |

The UA is a plain Windows Chrome string with no version suffix. Worth varying if you start getting 403s.

## Debugging

- Every verify response body is logged. `too_fast` means the pre-solve delay was too short; a wrong-`x` rejection means the match landed off target.
- Add a temporary `console.log(match)` after `matchTemplate` to see the score. A low score on an otherwise clean image means the piece crop is misaligned, not that the matcher is broken.
- Log `blocks.length` and both key offsets after the scan to confirm the module still has the expected shape.
- The `jitter` variable exists purely as an insertion point for sub-pixel or ±1px offsets; it is currently a no-op.
- `sharp` failures surface as a raw decode error with no URL attached — log `bgUrl` and `pieceUrl` first.

## Known rough edges

- No retries on network errors. A transient failure anywhere kills the run.
- `attempts === 0 ? X : X` in the wait calculation has two identical branches.
- `if (!verifyResponse.ok && verifyResponse.status !== 200)` — the second clause is unreachable.
- The `for` loop in `solveSliderCaptcha` is bounded at 1, so the `retry_after`-without-`too_fast` path never re-verifies.
- Brute-force pair search is O(n²) decrypts. On a module with many blocks this is seconds of CPU.
- Block-level key extraction assumes 32-byte segments starting on 32-byte boundaries with no interleaving.
- `CookieJar` ignores domain/path/expiry entirely.
- `matchTemplate` uses only `x` and never returns or checks `y`.
- Regex-based config extraction breaks on `};` inside a string value.
- No concurrency, no caching, no persistence. Every run redoes everything.
- Fixed 2px sampling means a 1px-accurate solve is not guaranteed.

## Suggested module layout

If this grows past a debug script:

```
src/
  crypto/chacha20.js      chacha20Block, decryptStreamUrls, xorKeys
  wasm/leb128.js          three readers
  wasm/scan.js            findChaChaKeyOffsets
  wasm/data-section.js    readWasmDataBlocks
  wasm/key-recovery.js    decryptLiveStreamUrls ladder
  captcha/jar.js          CookieJar
  captcha/images.js       loadImagePixels
  captcha/match.js        matchTemplate
  captcha/solver.js       solveSliderCaptcha
  flow/resolve.js         stages 1-3
  flow/stream.js          stage 5
  index.js                orchestration, CLI
```

`package.json` with `"type": "commonjs"`, a `start` script, and `sharp` as the sole dependency is enough.

## Legal

`vidsrc.sh` is an aggregator, not a rights holder — the URLs it hands out point at third-party hosts whose availability and legality vary by region. This script does not download anything; it resolves URLs. Add your own rate limiting before running it in bulk, because nothing here paces requests beyond the CAPTCHA's own timing constraints.