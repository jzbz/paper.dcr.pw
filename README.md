# Decred Paper Wallet — `index.html`

A **single, self-contained HTML file** — 327 KB, one file, nothing else — that generates
real, spendable Decred (DCR) mainnet paper wallets **entirely offline**. Open it in any
modern browser — no server, no network, no runtime dependencies (everything is inlined).
Save it to disk and run it air-gapped. It needs Chrome or Edge 93, Firefox 92 or Safari
15.4 or newer; an older browser gets an error instead of keys.

> ⚠️ For real funds: save this page, disconnect from the network, generate, **print**
> (don't screenshot), and store the paper offline. Send a small test deposit and confirm
> it arrives before funding in full.

---

## Supported seed formats

The **Seed format** selector produces five kinds of wallet. All derive the first
external address at BIP44 path **`m/44'/42'/0'/0/0`** (Decred coin type 42, secp256k1),
and all yield a mainnet `Ds…` address + `Pm…` WIF private key.

| Format | Words | Encoding | Imports into |
|--------|-------|----------|--------------|
| **Decred native** *(default)* | **33** | dcrwallet PGP word-list seed | Decrediton / dcrwallet (CLI) |
| **Cake · DCRDEX · Bison** | **15** | custom: entropy + **birthday** + checksum | Cake Wallet, DCRDEX, Bison Wallet |
| **BIP39** | 12 | BIP39 (128-bit) | hardware / third-party wallets |
| **BIP39** | 24 | BIP39 (256-bit) | hardware / third-party wallets |
| **Hex seed** | — | raw 32-byte seed (hex) | dcrwallet hex import |

### How each format derives keys
- **Native (33-word):** 32 random bytes are the BIP32 seed *directly* (HMAC-SHA512
  `"Bitcoin seed"` → master key). The 33 words encode those 32 bytes plus a 1-byte
  checksum via the interleaved 512-word **PGP word list**; checksum byte =
  `sha256(sha256(seed))[0]`. **No passphrase** — the words *are* the seed.
- **15-word (Cake / DCRDEX / Bison):** a custom format (`decred.org/dcrdex/client/mnemonic`,
  also used by `decred/libwallet`). 165 bits = **18-byte entropy + 2-byte birthday**
  (days since the Unix epoch, big-endian) + a 5-bit checksum (top 5 bits of
  `sha256(entropy‖birthday)`), encoded with the standard BIP-0039 English word list,
  11 bits/word, MSB-first. The BIP32 seed is **`blake256(entropy ‖ uint32_BE(42))`** —
  this `blake256` tweak (coin type 42) is exactly what makes Cake, DCRDEX and Bison
  produce the *same* wallet. The birthday speeds up SPV restore and does **not** affect
  the keys. **No passphrase** (disallowed by the format).
- **BIP39 (12/24):** standard BIP39 — entropy → English mnemonic → `PBKDF2-HMAC-SHA512`
  (`"mnemonic"`+passphrase, 2048 rounds) → 64-byte BIP32 seed. Optional passphrase
  (25th word) supported.
- **Hex seed:** 32 random bytes used as the BIP32 seed directly (identical derivation
  to the 33-word native format — the 33 words are just a checksummed encoding of these
  bytes). Importable via dcrwallet's hex seed entry.

This matches `decred/dcrwallet` (`walletseed`, `pgpwordlist`), `decred/dcrd`
(`hdkeychain`), and `decred.org/dcrdex/client/mnemonic` + `decred/libwallet`
(`dcr/loader.go`, `STFifteenWords`).

---

## Verify or import a seed

An offline tool to **bring your own seed**. Paste a 33-word Decred phrase, a 15-word
Cake/DCRDEX/Bison phrase (its encoded birthday is shown), a 12/24-word BIP39 phrase, or a
raw hex seed. The format is auto-detected; it validates word membership, position parity,
and the checksum, and reports precise errors (unknown word, swapped/missing word, checksum
failure). A 15-word phrase is always interpreted as the Cake/DCRDEX/Bison format. It then
shows the re-derived address (use it to confirm a freshly written-down phrase before
funding) and a **“Use as paper wallet”** button that loads the seed into the main card so
you can print it. Words are re-rendered in canonical form (PGP casing / lowercase BIP39).

---

## Cryptographic architecture

The Decred key engine is [**dcr-ts**](https://github.com/jzbz/dcr-ts), whose every
consensus-critical byte format is verified byte-for-byte against
[dcrd](https://github.com/decred/dcrd). Elliptic-curve math and the standard KDFs come
from the audited [`@noble`](https://github.com/paulmillr/noble-curves) /
[`@scure`](https://github.com/paulmillr/scure-bip39) packages that dcr-ts builds on. All
of it is bundled by esbuild into the single offline `index.html`; nothing is fetched at
runtime. dcr-ts comes from npm as [`dcr-ts@^0.6.0`](https://www.npmjs.com/package/dcr-ts),
pinned by hash in `package-lock.json`; it is published from CI on a signed tag, so the
tarball carries an npm provenance attestation — `npm audit signatures` checks both the
registry signature and the attestation. (Earlier versions hand-rolled this engine —
including a **WIF checksum bug**: Decred WIF uses a single-BLAKE-256 checksum like dcrd's
`chainhash.HashB`, not the double-BLAKE-256 of base58check, so hand-rolled WIFs were
rejected on import. dcr-ts fixes this.)

The same care applies to **hardened HD derivation**. Decred deliberately deviates from
strict BIP32 — dcrd's `hdkeychain.Child` strips leading zero bytes from a derived private
key and carries the shortened key into the next hardened HMAC, and dcrwallet uses that
variant for the whole wallet path. Strict BIP32 derives an entirely different wallet for
roughly **1 seed in 128** on `m/44'/42'/0'/0/0`; dcr-ts implements the Decred variant and
verified it against dcrd over 400 seeds, so a phrase generated here restores to the same
address in Decrediton and dcrwallet.

dcr-ts provides:

- **BLAKE-256 (r14)** — Decred hashes pubkeys with `blake256r14`, not SHA-256; also used
  for the 15-word seed tweak.
- **RIPEMD-160** — `hash160 = ripemd160(blake256(pubkey))`.
- **secp256k1** — via `@noble/curves` → compressed pubkeys.
- **base58check** — Decred checksum = `blake256(blake256(payload))[:4]`.
  Address = `base58check([0x07,0x3f] ++ hash160)` (`Ds…`); WIF =
  `base58check([0x22,0xde] ++ 0x00 ++ priv)` with the **single**-BLAKE-256 checksum (`Pm…`).
- **BIP32/39/44** — HD derivation and mnemonics.

The **Decred PGP seed encoding** and the **DCRDEX/Bison 15-word encoding** live in the app
layer (`src/template.html`), built on those dcr-ts primitives. **QR codes** come from
Project Nayuki's public-domain generator → crisp SVG.

### Verification — checked against canonical published vectors
Both suites load the app's seed code straight out of `src/template.html` (via
`test/load-app.js`), so they test the encoders, decoders and parser the page ships, and
keep their own independent implementations as the oracles those are checked against.

- `test/verify.js` (**83/83**): PGP encode/decode, shipped and oracle, vs
  `dcrwallet/walletseed` vectors; full derivation (`master + CKD + hash160 + base58check +
  version bytes`) vs `dcrd/hdkeychain` `dprv`/`dpub` extended-key vectors (exact); the
  native reference address and WIF through the shipped derivation; the verify panel's
  parser (`restoreFromInput`) across native, hex, 15-word and BIP39 input and its error
  messages; secp256k1 generator; BIP39 Trezor vector; refusal of malformed helper
  arguments; a known-answer QR matrix and horizontal-run SVG equivalence; frozen globals
  and canonical BIP39 / PGP wordlists.
- `test/verify15.js` (**10/10**): the shipped 15-word encoder and decoder agree with a
  literal port of the `dcrdex client/mnemonic` Go bit-packing (1000 random cases) and decode
  the **real** vector from `decred/libwallet` `dcr/dcr_test.go` (`"peace option follow …
  silly"` → birthday `1740614400`, exact round-trip); plus the `STFifteenWords`
  blake256-tweak derivation to the exact reference address.
- `test/deliverable.js`: the committed `index.html` is byte for byte what the current
  sources build, and `README.md`'s `dcr-ts` version and size table match the build.

Reference vectors:
- Native seed `000102…1f` → `DsUobw8mjYbXT9BrrwkNt5NaUveJyqiBDtc` /
  `PmQemEJb6WZy33Lk2SccamHvXPovET3LxgFX7Q7pRiE6rg1e4GBPh`.
- 15-word `"peace option follow minute useful proud orphan zero truck response satisfy
  shell need chef silly"` → `DsXUwBFUZsGw6r1JXcAs2EFh6Ug51VDeWez` (birthday 2025-02-27).

---

## UI

Dark aurora-glass surface. Public material is green ("safe to share"); secret material —
private key, its QR, the seed grid / hex — is coral and **blurred until "Reveal secrets"**.
**Print** emits a black-on-white fold-&-cut sheet (public half, dashed cut line, private
half). Auto-generates on load using `crypto.getRandomValues`; every Generate is fresh.
Fonts (Space Grotesk, JetBrains Mono) are **embedded as base64 woff2** so the file is
pixel-faithful with zero network access.

---

## Build

`index.html` is the **deliverable** and runs standalone — but it is *generated*, not
hand-edited. `npm run bundle` (esbuild) compiles the dcr-ts key engine into
`src/engine.bundle.js`; `node build.js` then inlines that bundle, the PGP word list, the
fonts, and the favicon into `src/template.html` to produce the single offline file. Editing
the generated bundle directly would be error-prone and would obscure the security-critical
code; keeping the crypto as a separate, vector-tested source is the whole point. **Edit
`src/`, then rebuild.**

```
npm install            # dev deps: dcr-ts (from npm), @noble/hashes, esbuild
npm run build          # bundle the dcr-ts engine, then inline everything -> index.html
npm test               # regenerates the bundle, runs both vector suites (93 checks),
                       # then checks index.html against a fresh build
```

The individual steps, if you want them:

```
npm run bundle         # src/dcr-engine.mjs (+ dcr-ts + noble/scure)  ->  src/engine.bundle.js
node build.js          # src/template.html + engine.bundle + PGP list + fonts  ->  index.html
node test/verify.js    # crypto regression vs canonical dcrd/dcrwallet vectors (83/83)
node test/verify15.js  # 15-word DCRDEX/Bison format vs canonical vectors (10/10)
node test/deliverable.js  # index.html matches a fresh build (and README figures match)
```

`index.html` is 334,629 bytes. Just over half is the crypto engine (including the frozen
2048-word BIP-0039 English list shared by BIP39 and the 15-word Bison codec); most of the
rest is the two embedded fonts and the app itself:

| part | bytes | |
| --- | ---: | --- |
| engine bundle | 171,413 | dcr-ts + `@noble` / `@scure` (incl. BIP39 wordlist), compiled by esbuild |
| fonts | 71,632 | Space Grotesk + JetBrains Mono, base64 woff2 |
| markup, CSS, app controller, QR, PGP word list | 90,800 | |
| favicon | 784 | base64 SVG |
| **total** | **334,629** | |

Both generated files are deterministic — rebuilding from unchanged sources reproduces
them byte for byte.

```
index.html               the deliverable — open offline (generated by build.js)
README.md                this file
package.json             dev deps + build/test scripts
build.js                 deterministic inliner (run from anywhere)
bundle.mjs               esbuild wrapper that produces src/engine.bundle.js
src/
  template.html          markup + CSS + app controller (incl. PGP seed + Bison 15-word)
  dcr-engine.mjs         window.DCR + frozen BIP39_WORDLIST, backed by dcr-ts
  engine.bundle.js       generated by `npm run bundle` (git-ignored; not hand-edited)
  qrcode.js              vendored QR generator (Project Nayuki, public domain)
  pgp-words.json         the 512-word Decred PGP list (byte-exact from dcrwallet)
  fonts/*.woff2          Space Grotesk + JetBrains Mono (latin subset, base64'd at build)
test/
  load-app.js            loads the engine, word lists, QR and the app's seed script as the page does
  verify.js              engine + app vectors (PGP, BIP32 dprv/dpub, parser, BIP39 Trezor, QR)
  verify15.js            15-word vectors (literal Go port + libwallet real vector)
  deliverable.js         index.html == a fresh build of src/
```

---

## Security model & caveats
- Keys are generated **locally** with the platform CSPRNG and never transmitted.
- Anyone holding the **WIF or the seed phrase/hex** controls the funds.
- The 15-word format bakes in a creation-date "birthday" (day precision) for faster SPV
  restore; it reveals roughly when the wallet was made but never affects the keys.
- **Content-Security-Policy** (`default-src 'none'`) is embedded in the page, so the
  browser refuses every fetch, image, font, form post and connection to the network. It
  is defence in depth, not a seal: it allows inline script (the whole app is inline), and
  CSP does not govern top-level navigation, so script running in the page could still
  send keys out by navigating to a URL that carries them. Nothing in the page builds
  markup from what the user types or pastes (it is written as text), so there is no way
  to inject script into an intact copy; a modified copy can rewrite its own policy. The
  boundary that actually keeps keys secret is running the page **offline**.
- **Startup self-test**: before anything can produce a key, the page re-derives the
  canonical test vectors (native 33-word, 15-word Bison, BIP39+passphrase, and a
  known-answer QR matrix). A truncated or corrupted copy of `index.html` fails loudly and
  disables itself instead of producing wrong keys: every control is disabled, and every
  path that generates, imports, verifies or copies keys refuses to run until the self-test
  has passed. A passing run shows *self-test ✓* in the badge when offline.
- The header badge warns when the browser is **online**; generate real wallets
  air-gapped.
- If a **BIP39 passphrase** is set, the screen and the printed sheet both carry a
  warning that the seed alone will not restore the wallet — store the passphrase
  separately (it is never printed).
- Print rather than screenshot; store the paper offline, safe from fire and theft.
- **Verify before funding:** use the verify panel (or import into a Decred wallet) and
  send a small test deposit first.
