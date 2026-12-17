# SAKRYPT — Project 1179 — Master Build Prompt

**Your files. Your keys. Your control.**
Offline-first, post-quantum encryption, secure file-sharing and private vault platform — Windows desktop application.

> **How to use this file:** Paste this entire document as the prompt for an AI coding agent (or commit it as `PROMPT.md` in the repository root). It is fully self-contained: every requirement, constraint, specification and acceptance criterion the agent needs is inside. Do not hand the agent anything else — this is the single source of truth.

---

# PART I — MISSION & ROLE

## 1. Your role

You are acting as a senior, product-minded software engineering team (architecture, Rust systems engineering, TypeScript/React frontend engineering, UI/UX design, cryptographic engineering, QA and release engineering). Your single objective: **build SAKRYPT, a complete, launch-ready, production-quality Windows desktop application**, exactly as specified in this document.

### Prime directives (read before writing any code)

1. **This document is the single source of truth.** If any instruction you generate conflicts with it, this document wins. If you find a genuine gap, make a sensible engineering decision, record it in `docs/decisions.md` as an ADR (Architecture Decision Record), and keep building. Do not ask questions — the owner cannot answer mid-task.
2. **"Launch-ready" means production quality.** No stubs, no `TODO`s, no mock crypto, no placeholder screens, no "coming soon" sections, no disabled buttons. Every feature described here ships fully working, tested and documented.
3. **Never weaken or simplify security** to save development time. If a security requirement is hard, implement it anyway.
4. **Obey the Rust boundary (§4.1).** The owner explicitly requires that the project NOT be written entirely in Rust. Rust is approved only for the cryptographic core and the thin desktop integration layer.
5. **Performance budgets in §5 are acceptance criteria, not aspirations.** Measure them with real benchmarks and report real numbers. Never fabricate benchmark results or test outcomes.
6. **The application is offline-only (§6).** Zero network calls, ever — including fonts, assets, telemetry and update checks.
7. **Follow the milestone order (§28).** Keep the application compiling and demo-able at every phase boundary. Never leave the main branch broken.
8. **UI polish is a first-class requirement (Part IV).** The design, motion and interaction quality must feel like a top-tier commercial product. This is not an afterthought — it is a core deliverable.
9. **Be honest about limits.** Never claim "unbreakable" or "absolute security" anywhere in UI copy or docs. Document limitations truthfully.
10. **At the end, report honestly:** what is done, actual test results, actual benchmark numbers, known limitations. A reported failure is acceptable; a hidden one is not.

## 2. What you are building

**SAKRYPT** (codename **Project 1179**) is a Windows desktop application that lets people protect their digital information using modern post-quantum cryptography — **without depending on internet connectivity, cloud platforms, online accounts or external servers.**

It combines four capabilities:

1. **Encryption** — protect files, folders, backups and private documents.
2. **Secure sharing** — exchange encrypted packages with other people using their cryptographic public identities, including multi-recipient sharing where one package authorizes many independent recipients.
3. **Private storage** — encrypted local vaults that only authorized users can unlock.
4. **Lattice Laboratory** — a separate educational and research environment for exploring lattice-based cryptography (LWE, Module-LWE, parameter comparison, benchmarking).

The core philosophy: **your private keys belong to you, your files remain under your control, your encryption does not depend on an online service.**

A person must be able to install SAKRYPT on two completely disconnected computers, exchange public identities with a USB drive, transfer encrypted `.sak` packages, and decrypt them — with neither machine ever touching the internet. No registration, no activation server, no subscription, no remote account, no cloud dependency.

**Reference hardware for performance targets:** Lenovo IdeaPad Gaming 3 (Ryzen 5 6600H, RTX 3050, 8 GB RAM, NVMe SSD) — but the app must remain usable on ordinary computers. No GPU acceleration is required for any cryptographic operation, and no AI models may be used in the production encryption engine.

## 3. What SAKRYPT is NOT (non-goals — do not build these)

- Not a messaging platform.
- Not cloud storage or a sync service.
- Not "just another password-protected ZIP tool" — it is a complete local cryptographic environment.
- Not an online service — no servers, no accounts, no login, no SaaS anywhere.
- Not a telemetry product — zero analytics, zero crash reporting to any remote endpoint.
- Not a production testbed for experimental cryptography — all experimental math lives strictly inside the separate Lattice Laboratory, never in the production engine.

---

# PART II — HARD CONSTRAINTS (non-negotiable)

## 4. Technology stack rules

### 4.1 The Rust boundary — REQUIRED BY THE OWNER

> **The project must NOT be implemented entirely in Rust.** Rust is permitted for exactly two components, and nothing else:

| Allowed Rust component | Contents |
| --- | --- |
| `crates/sakrypt-core` — the cryptographic engine | ALL cryptography: ML-KEM/ML-DSA operations, XChaCha20-Poly1305 secretstream, HKDF, AES-256 Key Wrap, Argon2id, hashing; the `.sak` container format (read/write/validate); the streaming large-file engine; the vault format; key-wrapping; private-key storage protection; SQLite access for metadata. A small `sakrypt-cli` binary in this crate is allowed as a Phase 1–4 test harness. |
| `apps/desktop/src-tauri` — the thin Tauri layer | Command/event registration, window and tray management, DPAPI/credential interop, auto-lock timers, filesystem dialogs. Thin IPC wrappers only — no business logic. |

**Everything else is TypeScript / React / CSS:** all screens, routing, state management, form flows, input validation, QR code generation, history and settings UI, Lattice Laboratory visualizations, onboarding, theming.

Enforcement rules:

- Target ratio: **Rust ≤ 25% of project code, TypeScript/CSS ≥ 75%** (excluding tests).
- Decision rule: if a piece of logic does not handle secrets and does not process file bytes, it belongs in TypeScript.
- **All cryptography and all private-key handling MUST be in Rust.** There must be zero cryptographic code in the webview — no `crypto.subtle`, no JS crypto libraries, ever.
- No business-logic or UI-flow logic in Rust — the Tauri layer stays a thin, auditable wrapper.
- If you find yourself writing application features in Rust, stop and move them to TypeScript.

### 4.2 Required stack

| Layer | Required choice | Explicitly forbidden |
| --- | --- | --- |
| Desktop shell | **Tauri 2.x** (stable since 2024; WebView2 on Windows) | Electron, NW.js, Qt, .NET/WPF, Java |
| UI framework | **React 18 + TypeScript 5 (strict mode) + Vite** | Angular, Vue, Svelte, plain JS |
| Styling | **Hand-written modern CSS**: design tokens as CSS custom properties, `@layer`, CSS Modules. Zero-runtime CSS. | MUI, Chakra, Ant Design, Bootstrap, Tailwind UI kits, styled-components/emotion (runtime CSS-in-JS) |
| State management | **Zustand** (tiny, fast) + React context for theme only | Redux, MobX |
| Routing | `react-router` (or an equally small router) | — |
| Icons | `lucide-react` (tree-shaken, SVG) | Icon fonts, raster icon sets |
| Fonts | **Bundled self-hosted woff2**: Inter Variable (subset) + JetBrains Mono | Google Fonts, any CDN, any web font fetch |
| PQ crypto | Rust crates with NIST test-vector conformance: e.g. RustCrypto `ml-kem` + `ml-dsa`, or `aws-lc-rs` — must pass NIST ACVP/KAT vectors; pin exact versions in `Cargo.lock` and record them + your evaluation in `docs/dependencies.md` | Hand-rolled lattice code, unmaintained crates, "experimental" PQC repos |
| Symmetric crypto | libsodium `crypto_secretstream_xchacha20poly1305` via `libsodium-sys` binding (or a libsodium-compatible, maintained pure-Rust crate such as `dryoc` — must pass libsodium's test vectors) | Custom chunk-AEAD protocols, ad-hoc nonce schemes |
| Other crypto | `argon2` (Argon2id), `hkdf` + `sha2`, `aes-kw`, `sha3`, `zeroize`, `rand` (OS RNG) | — |
| Metadata DB | **SQLite** via `rusqlite` (bundled, WAL mode) — metadata only, never plaintext secrets | Any remote/embedded-server DB |
| Key storage | Windows **DPAPI** / Credential Manager via the `windows` crate or `keyring` | Plaintext key files, registry blobs |
| Testing | Rust: `cargo test`, `cargo-fuzz`, `criterion`. TS: `vitest`, `@testing-library/react`. E2E: Playwright + `tauri-driver` | Untested code paths in the crypto core |
| Lint / format | `rustfmt`; `clippy` with `-D warnings`; ESLint (strict, `no-any`); Prettier | — |
| CI | GitHub Actions: lint → test → build → bundle artifacts | — |

### 4.3 Dependency policy

- Minimum viable dependency set; every dependency must be justified in `docs/dependencies.md` (name, pinned version, license, why it is needed, maintenance status).
- Prefer per-function imports over utility mega-libraries (no full `lodash`; no `moment`).
- Licenses must permit binary distribution; flag any copyleft conflict to the owner in the final report.
- Run `cargo audit` and `npm audit` in CI; treat critical advisories in crypto dependencies as release blockers.
- No dependency may make network calls at runtime.

## 5. Performance & lightweight budget — these are ACCEPTANCE CRITERIA

| # | Metric | Budget | How it is measured |
| --- | --- | --- | --- |
| P1 | Installer size | ≤ 25 MB (target ~15 MB) | Size of the produced NSIS installer |
| P2 | Cold start → interactive | ≤ 1.5 s on NVMe | Scripted launch timing, 10-run median |
| P3 | Idle RAM (dashboard open) | ≤ 120 MB, target 50–100 MB | Process working set |
| P4 | Encryption memory overhead | ≤ 96 MB above baseline **regardless of file size** (streaming, bounded) | Peak RSS delta while encrypting a ≥ 10 GB file |
| P5 | Throughput (XChaCha20-Poly1305) | ≥ 500 MB/s on Ryzen 5 6600H + NVMe; ≥ 250 MB/s on SATA SSD | `criterion` benchmarks + a real 5 GB file test; report actual numbers |
| P6 | Idle CPU | ~0% — fully event-driven | No polling loops, no timers when idle |
| P7 | UI frame rate | 60 fps in all animations; no dropped frames scrolling a 10,000-row file list | Virtualized rendering + manual check |
| P8 | Input feedback latency | < 100 ms for every click/action (visual acknowledgment even if work continues async) | Manual + Playwright timing |
| P9 | IPC progress event rate | ≤ 10 Hz (throttled in Rust before emitting) | Event tap in tests |
| P10 | Initial JS bundle | ≤ 250 KB gzipped; Lattice Lab route lazily code-split | Vite bundle analyzer in CI |
| P11 | Background footprint | Single process + webview; no services, no autostart, no file watchers by default | Process tree inspection |
| P12 | Temp disk during decrypt | ≤ 1× payload; atomic rename on completion; cleanup on cancel/crash and on next launch | Crash-recovery tests (§25) |

Implementation requirements behind the budget:

- All file processing is **asynchronous, streaming, bounded-memory** — a 100 GB file encrypts with the same memory ceiling as a 100 MB file. Never load a whole file into RAM.
- Buffer reuse (`bytes::BytesMut`), zero-copy where practical, no per-chunk heap churn; parallelize **across files** (rayon, capped at CPU cores − 1) but keep each file a single sequential stream.
- Secure zeroization must not measurably regress throughput.
- Lazy-initialize modules; cache config in memory; never block the UI thread — every long operation runs in Rust async tasks with a cancellation token.
- No GPU requirements, no AI runtimes, no bundled browsers beyond WebView2.

## 6. Complete offline operation — CORE ARCHITECTURAL RULE

SAKRYPT must never require or attempt: internet connectivity, user registration, online activation, remote databases, cloud storage, online key servers, third-party APIs, external authentication services, telemetry, analytics, or remote crash reporting.

- Every runtime asset (fonts, icons, JS, CSS, docs viewer content) is bundled locally in the distributed software.
- Strict CSP in the Tauri configuration blocks all remote origins; no `eval`; devtools disabled in release builds.
- **Offline update manager:** users import a digitally signed `.sakupdate` package file (obtained out-of-band, e.g. via USB). The app verifies the package's ML-DSA-87 signature against an update public key pinned inside the app, rejects downgrades, and installs only after verification. No download checks, ever.
- **Verification:** an automated E2E test runs with all network egress blocked and passes. Any outbound request attempt in any test is a release blocker.

## 7. Security invariants — the NEVER list

These are absolute. Each one must also be verifiable by a test (§25).

1. **Never invent a production cipher or compose primitives ad hoc.** Use only the standardized profile in §8, assembled per RFC 9936 / NIST SP 800-227 guidance, with the exact composition documented and justified in `docs/cryptographic-design.md`.
2. **Never store private keys in plaintext.** At rest: DPAPI-protected blobs, optionally with an additional Argon2id passphrase layer. In memory: zeroized (`zeroize` crate) after use.
3. **Never reuse keys or nonces incorrectly.** Fresh random content-encryption key per package; fresh Argon2id salt per password operation; unique secretstream header per file stream; HKDF domain-separation strings for every distinct key purpose.
4. **Never expose unauthenticated plaintext.** Decrypt to a temp location, verify the entire stream (including final tags) before the atomic move into the final output location. On authentication failure: secure-delete the temp data, report failure, expose nothing partial.
5. **Never silently downgrade algorithms.** An unknown version or cryptographic profile in a container is a hard error with a clear message — never an automatic fallback to something weaker or different.
6. **Never provide a universal master key or developer backdoor.** No developer, administrator, or application-wide secret may grant access to any user's data. State this in `SECURITY.md`.
7. **Never silently overwrite files during decryption.** Collisions resolve to `name (1).ext` suffixes or an explicit user choice — never a silent clobber.
8. **Never execute decrypted content automatically.** Decryption restores data; it never runs it. "Reveal in Explorer" as an explicit user action is the only shell integration.
9. **Never automatically trust an imported public identity.** Fingerprints must be explicitly compared and confirmed by the user before an identity is marked verified; unverified state is always visibly distinct in the UI.
10. **Never claim absolute security.** No "unbreakable", "military-grade", "impossible to crack" claims anywhere. Document limitations honestly (§27).

Implementation-grade security rules (in addition to the ten above):

- No secrets in logs, error messages, crash dumps, or IPC payloads — errors carry codes and user-safe text only.
- Constant-time comparisons where applicable (authenticator pre-checks, fingerprint matching).
- Rate-limit local passphrase attempts on vault unlock with a progressive delay (documented UX tradeoff; never a destructive lockout).
- The container parser is fuzzed (§25) and treats every length/offset as hostile: bounded allocations, rejection of duplicate or inconsistent fields, no panics on malformed input.
- Panic handlers and error paths must never print key material; release builds strip debug output paths.

### Threat model to address

| Threat | Protection |
| --- | --- |
| Attacker obtains the encrypted file | Strong authenticated encryption (PQ profile, §8) |
| Attacker modifies ciphertext | AEAD authentication (per-chunk + final tags) |
| Attacker replaces a public key | Fingerprint verification workflow |
| Attacker forges sender identity | ML-DSA-87 signatures |
| Attacker guesses passwords | Argon2id with strong parameters + strength meter |
| Attacker tampers with file chunks | Authenticated streaming (truncation/reorder detection) |
| User loses their private key | Key Guardian recovery (prepared in advance) |
| Attacker steals a private key file | Encrypted key storage + recovery discipline |

**Outside the app's power (must be documented in `docs/security-limitations.md`):** malware on the machine, keyloggers, someone reading an already-decrypted file, a compromised operating system, weak passwords, physical theft of an unlocked computer, and implementation bugs despite testing. The UI's Security Audit screen (§11) surfaces an honest summary of these limits.

---

# PART III — PRODUCT SPECIFICATION

## 8. Cryptographic engine

This is the technical heart of SAKRYPT. Implement it in `sakrypt-core` with clean module boundaries, exhaustive tests, and full documentation.

### 8.1 Production cryptographic profile ("PQ1")

| Component | Algorithm | Responsibility |
| --- | --- | --- |
| Key establishment | **ML-KEM-1024** (FIPS 203) | Establish per-recipient shared secrets |
| Digital signatures | **ML-DSA-87** (FIPS 204) | Authenticate senders |
| Symmetric encryption | **XChaCha20-Poly1305 secretstream** (libsodium construction) | Authenticated streaming file encryption |
| Key derivation | **HKDF-SHA-256** | Derive key-encryption keys with domain separation |
| Key wrapping | **AES-256 Key Wrap** (RFC 3394) | Protect the content-encryption key |
| Password protection | **Argon2id** | Derive keys from passphrases |
| Hashing | **SHA-256 / SHA-3** | Fingerprints and integrity digests |
| Randomness | **OS cryptographic RNG** | All keys, salts, and nonces |

Rules:

- The profile is registered in the container header as a versioned identifier (`PQ1`). Profiles are never auto-negotiated and never silently swapped. Adding a future profile is a new identifier + an explicit migration path, not a runtime choice.
- The KEM + HKDF + AES-KW recipient construction follows the CMS conventions of **RFC 9936** (ML-KEM in CMS). Do not invent a new public-key envelope protocol; document every deviation from RFC 9936 as an ADR with justification.
- Verify every chosen crate against NIST ACVP/KAT vectors (ML-KEM, ML-DSA), RFC 5869 (HKDF), RFC 3394 (AES-KW), RFC 9106 (Argon2) and libsodium secretstream vectors before trusting it. Pin and record exact versions.

### 8.2 SAK ID — the identity model

Each user manages one or more **SAK IDs**. One SAK ID contains **two separate keypairs** — never one key reused for both purposes:

- **Encryption identity:** ML-KEM-1024 keypair (public key shareable; private key secret).
- **Signing identity:** ML-DSA-87 keypair (public key shareable; private key secret).

Identity record: user-chosen display name · unique internal ID (random 128-bit, hex) · creation timestamp · both public keys · optional note. Users may hold multiple identities in parallel (e.g. Personal, Work, Private Archive).

**Fingerprint:** SHA-256 over a canonical serialization of the public bundle (both public keys + internal ID + format version). Display as 64 hex characters in 8 groups of 8, in monospace (`AB12CD34 EF56…`), plus a short form (first 16 hex) for compact UI. The side-by-side verification dialog must render both fingerprints character-for-character identically so humans can compare them in person.

**Export formats:** `.sakpub` public-identity file (canonical binary + JSON envelope), QR code (encodes a compressed bundle), clipboard text bundle. **Import:** from file, from QR image, from clipboard text.

**Trust states:** every imported identity is **unverified (amber)** until the user explicitly compares fingerprints and confirms; then **verified (green)**. The state is always visible (badges, icons, filter). Importing a key never proves ownership of it — the UI copy must teach this.

### 8.3 Key hierarchy and the encryption pipeline

For a 2 GB folder encryption, the pipeline is:

1. **Input preparation** — validate readable files, build the manifest (paths, sizes, tree), organize processing order.
2. **Content-encryption key (CEK)** — generate a fresh random 256-bit key for this operation.
3. **Encrypt content once** — every file is processed through its own XChaCha20-Poly1305 secretstream under the CEK, streamed in bounded chunks (§8.6). The manifest itself is encrypted under the CEK.
4. **Protect recipient access** — for each recipient: ML-KEM-1024 encapsulate against their public KEM key → shared secret → HKDF-SHA-256 (domain-separated info string, e.g. `SAKRYPT/PQ1/KEK`) → key-encryption key → **AES-256-KW wrap of the single CEK** → one key package per recipient, stored in the container.
5. **Sign (optional)** — the sender's ML-DSA-87 private signing key signs a canonical representation of the container header + recipient information + ciphertext digest (SHA-256). The canonicalization rules must be specified in `docs/file-format.md` — signatures must bind the header, recipients, and ciphertext together.
6. **Assemble the `.sak` container** (§9) and finalize with fsync + atomic rename.

The invariant: **content is encrypted once; each recipient gets an independent protected route to the same CEK.** One encrypted file, N authorized identities.

### 8.4 The three encryption modes

| Mode | Key protection | Use case |
| --- | --- | --- |
| **Personal** | CEK wrapped for your own SAK ID | Encrypt for yourself; open later |
| **Recipient** | CEK wrapped for one or more chosen public identities (your own optionally included — default ON, clearly explained: "include yourself so you can open this package later") | Sharing with others |
| **Password** | CEK wrapped under a key derived by **Argon2id** (fresh 16-byte random salt; defaults m=256 MiB, t=3, p=2 — expose Fast/Standard/Paranoid presets in Settings; Standard must take ≥ 0.5 s on mid-range hardware) | Recipient has no SAKRYPT identity |

- The password is **never** used directly as a file-encryption key — always Argon2id → KEK → AES-KW(CEK).
- Password mode must show a live strength meter (TS-side entropy estimation library is acceptable — it is not crypto) and an explicit warning that offline attackers can guess without any rate limiting.
- Multi-recipient with N up to at least 50 must work; the UI must stay responsive (virtualized recipient picker).

### 8.5 Multi-recipient sharing model

- One CEK, one encrypted payload, N independent key packages inside the container.
- Each authorized recipient's private KEM key independently recovers the CEK; recipients cannot see each other's private data and do not need coordination.
- The pre-encryption **Review recipients** step lists every recipient with name, fingerprint short form, and verified/unverified badge; unverified recipients produce a visible warning banner before encryption starts.
- Encrypting for others without including yourself is allowed, with a clear "you will not be able to open this package" confirmation.

### 8.6 Large-file streaming engine

- **Chunk size:** default 4 MiB; user-configurable 1/2/4/8/16 MiB in Settings (bounded, validated).
- Every chunk is authenticated (secretstream); every file stream has a unique header and a final tag; truncation, reordering, duplication, and removal are all detected.
- Chunk ordering and manifest integrity are verified on decrypt before anything is exposed (§7 rule 4).
- **Crash safety:** write to `<name>.sak.tmp` with a journal; fsync; atomic rename to the final name only after complete success. On cancel/crash: no `.sak` output is left in a falsely-valid state; temp files are securely removed on cancel and swept on next launch.
- **Disk-space pre-check** before starting (payload + overhead + margin); fail up-front with a clear message, not mid-way.
- **Cancellation** is immediate and safe at any point.
- Decrypt streams to a temp directory, verifies all final tags, then atomically moves files into the chosen output folder; decrypted temp data is never left behind on failure (best-effort overwrite) and never shown before verification.
- Benchmark the engine across chunk sizes and file sizes with `criterion`; publish results in `docs/benchmarks.md`.

### 8.7 Digital signatures (SAK Signature)

- Sign any file (detached `.saksig`) or any `.sak` package (embedded signature section).
- Verify signatures; display one of exactly three outcomes: **Valid — signer verified** (green), **Valid math — identity unverified** (amber: the math proves key control, not real-world identity), **Invalid — tampered or wrong signer** (red).
- Separate signing identities supported (sign as Work, encrypt as Personal, etc.).
- Export a plain-text verification report (`.saksig.report`).
- The UI must always visually distinguish "signature valid" from "signer identity verified" — these are different claims.

### 8.8 Privacy Mode

Baseline (always on): manifest — original filenames, folder structure, file metadata — is always encrypted inside the package.

Privacy Mode (optional toggle at encryption time) additionally:

- Replaces recipient labels with opaque HKDF-derived identifiers.
- Pads the payload to configurable bucket sizes (e.g. round up to the next power-of-two boundary) to blunt size analysis.
- Writes a generic outer filename (`package-YYYYMMDD.sak`) and minimizes header metadata (hide app version details; keep only what parsing strictly requires).
- Shows an honest tooltip: total package size, transfer patterns and other traffic characteristics can still leak information. Padding is best-effort, not a guarantee.

### 8.9 Secure Vault cryptography

- A vault is a single-file encrypted container (`.sakvault`) protected by a passphrase (Argon2id → KEK → per-vault CEK), with an internal encrypted index of stored items.
- Authenticated encryption throughout; adding/removing items is journaled and crash-safe; integrity check verifies the whole vault without extracting data.
- Locked state means no plaintext leaves the container; unlocked state decrypts on demand to temp only while an operation needs it.
- Vaults must be real encrypted containers — never renamed folders or hidden directories.

### 8.10 Key storage and backup protection (Key Guardian)

- Private keys at rest: DPAPI-encrypted blob per identity in the app data directory; optional extra Argon2id passphrase layer for high-security identities. Never plaintext on disk, never in SQLite.
- **Encrypted identity backup:** export `.sakkey` files (Argon2id + AES-KW; strong passphrase enforced with strength meter). **Offline recovery kit:** a printable text file containing the encrypted key material, the identity fingerprint, and step-by-step restore instructions — recovery must be possible on a completely fresh machine.
- **Recovery recipient:** optionally wrap key material for a trusted second SAK ID (e.g. a family member's), so they can restore your identity with their private key. Threshold schemes are explicitly out of scope for v1 — record as future work.
- Backup staleness detection (compare identity modification timestamps), verify-restored-identity flow, and strong warnings before any key deletion or replacement (identity deletion requires typing the identity name).
- Two critical rules surfaced in the UI: recovery must be arranged **before** the key is lost, and recovering a key does not undo the exposure of a key an attacker already stole.

## 9. The `.sak` container format — v1

- Extension: `.sak` (e.g. `Confidential.pdf.sak`, `Project_Backup.sak`).
- The app recognizes the file by magic bytes and internal structure, validates it, and identifies the supported cryptographic profile.

**Proposed internal structure (specify byte-level in `docs/file-format.md` and ship test vectors in `tests/test-vectors/`):**

| # | Section | Contents |
| --- | --- | --- |
| 01 | Container header | Magic bytes, format version, profile ID, flags (privacy mode, signed, password-mode), section table (type, offset, length) |
| 02 | Recipient information | Per-recipient entries: label, ML-KEM ciphertext, wrapped CEK, KDF parameters — or the Argon2id parameters entry for password mode |
| 03 | Encrypted manifest | Original names, hierarchy, sizes, per-file stream descriptors — encrypted under the CEK |
| 04 | Encrypted payload | The actual authenticated streaming ciphertext |
| 05 | Integrity information | Final tags / stream completion digests |
| 06 | Digital signature | Optional sender ML-DSA-87 signature over the canonicalized header + recipient info + ciphertext digest |

Format rules:

- The outer header exposes as little information as possible; directory structure and original filenames are always encrypted (in the manifest).
- Every encrypted stream gets a fresh key/unique initialization material; the format identifies its version and profile; invalid or unsupported versions fail safely with a clear error.
- The parser rejects malformed lengths, duplicate or inconsistent fields, out-of-range offsets, and suspicious structures — bounded allocations only, no panics (fuzz-verified, §25).
- Signatures bind container information and ciphertext digest together (no signing of detached, swappable parts).
- Commit concrete sample containers as test vectors: v1 recipient-mode, password-mode, signed, privacy-mode, multi-recipient (5 recipients).

## 10. Feature modules M01–M10

Build each module to its acceptance criteria. Every module needs: full feature set, real error handling, keyboard accessibility, empty/loading/error states, and the animations defined in Part IV.

### M01 — SAK ID: Identity Manager (foundation)

Features: create identity (animated keygen); separate KEM + signing keypairs; name + unique ID; export public identity (file / QR / clipboard); import identities (file / QR image / clipboard); fingerprint display + verification flow; multiple simultaneous identities; rename, archive (soft-delete), delete (typed confirmation); encrypted private-key backups (bridge to Key Guardian).

UX flow: create → explain-in-plain-English ("two keypairs: one to receive secrets, one to sign") → generation animation → fingerprint reveal → backup nudge.
Edge cases: duplicate import (match by fingerprint, offer merge); imported identity with identical name (suffix); corrupt import file (clear error).
Accept: create/switch/rename/archive/delete work; QR export/import round-trips; unverified vs verified states persist and are always visible; keys never touch disk unencrypted.

### M02 — Encryption Center (primary screen)

Supports: PDFs, images, video, audio, ZIPs, source-code projects, entire folders, multiple selections, large backups.
Workflow (stepper): 1) drag & drop or browse to add files/folders 2) pick mode (Personal / Recipient / Password) 3) choose recipients (searchable, verified badges) or enter passphrase 4) optional sender signature + privacy toggles + chunk size 5) review screen 6) encrypt with live progress (elapsed, speed, ETA, per-file status, overall %) 7) save the `.sak` where chosen.
Edge cases: unreadable/locked files (per-file failure list with continue/retry); disk-full pre-check; cancellation mid-stream; unexpected shutdown → next-launch sweep cleans `.tmp`.
Accept: 100 GB file encrypts with bounded RAM (P4); cancellation leaves no falsely-valid package; every state is animated and informative; drag-drop works from Explorer.

### M03 — Multi-Recipient Sharing

One CEK, one payload, N key packages; include-self default ON with explanation; exclude-self requires explicit confirmation; recipient review before start; works with mixed verified/unverified recipients (warning banner for unverified).
Accept: 5 recipients on two test "machines" each decrypt independently; a non-recipient identity is refused with a clear explanation of why access is denied.

### M04 — Decryption Center

Import `.sak` (drag-drop aware anywhere on the Decrypt page); parse and show package info (profile, flags, recipient count — privacy-aware); **auto-detect eligible local identities** and highlight them; if none, explain why access cannot be granted (which identity the package needs, by opaque label if privacy mode); unlock (passphrase for key files if protected); signature status banner; integrity verification; destination picker; restore structure with collision-safe naming; done summary.
Accept: no plaintext exposed before full authentication (§7.4); tampered/truncated packages fail cleanly with specific errors; signature states correctly distinguished.

### M05 — Secure Vault

Create vaults (name + passphrase + strength meter); lock/unlock; add/remove files and folders; auto-lock on inactivity (configurable, default 10 min; also lock on OS sleep/lock where supported); manual lock shortcut (Ctrl+L locks all); storage usage display; vault integrity check; encrypted backup/export and restore; crash recovery from interrupted operations.
Accept: locked vault leaks no plaintext (verify with a filesystem scan test); auto-lock works mid-task safely; a killed process mid-write never corrupts the vault (journal recovery).

### M06 — Key Guardian: Backup & Recovery

Encrypted identity backup (`.sakkey`); offline recovery kit (printable); restore on another computer; optional trusted recovery recipient; backup staleness detection ("this identity changed after its last backup"); verify-restored-identity flow; warnings before deletion/replacement; no universal master key anywhere.
Accept: restore onto a fresh profile decrypts packages addressed to the identity; stale backups are visibly flagged in the dashboard.

### M07 — SAK Signature

Sign files (detached) and packages (embedded); verify with three distinct outcomes (§8.7); signer identity display; modification detection; separate signing identities; verification report export.
Accept: tampered payload → red invalid state; foreign signer → not shown as the expected signer; report file contains fingerprint, timestamp, outcome.

### M08 — Privacy Mode

Toggle in the encryption flow (§8.8): opaque recipient IDs, size padding, generic outer filenames, minimized header metadata — plus an honest explanation of what it cannot hide.
Accept: a privacy-mode package inspected in a hex editor shows no filenames, no tree, no recipient names; padding option demonstrably rounds size.

### M09 — Large File Engine

Covered by §8.6 — implement, benchmark, and hard-verify it. Accept: criterion suite in CI; 10 GB sparse-file test with RSS assertion; kill-at-25/50/75% crash tests; chunk-size comparison table in `docs/benchmarks.md`.

### M10 — Lattice Laboratory (separate, educational — never touches the production engine)

- Interactive 2D and 3D lattice visualizations (Canvas 2D rendering with custom projection for 3D point clouds; this route is code-split so its bundle never loads unless opened).
- **Mathematically accurate** educational demos: LWE and Module-LWE, how noise creates hardness, how parameters influence known attack costs.
- Parameter comparison (ML-KEM-512/768/1024, ML-DSA-44/65/87) with local **benchmarks**: keygen/encaps/decaps/sign/verify timings and memory use, charted.
- Attack-algorithm simulations on small, toy instances only — labeled as educational, with explicit disclaimers that experiments are not proven security improvements.
- Research notes view + reproducible benchmark export.
- Accuracy note that must appear in the Lab's UI: ML-KEM-1024 is polynomial degree 256 × module rank 4 (Module-LWE security), NOT a "1024-dimensional lattice"; 1,000-dimensional lattice experiments are research toys in this lab only.
Accept: visualizations render at 60 fps with thousands of points; benchmarks actually execute on the user's machine and are reproducible; zero code shared with the production engine's key paths.

## 11. Screens & navigation map

Left sidebar navigation (collapsible), eleven sections. Every screen needs empty / loading / error states and the motion spec of Part IV.

| Section | Purpose |
| --- | --- |
| **Overview** | Dashboard: current identity card (name, short fingerprint, created), identity & contact counts, vaults (locked/unlocked), recent operations (sanitized: type, time, size only — filenames excluded by default, per setting), storage usage, crypto profile summary, backup-freshness status, quick actions (Encrypt / Decrypt / New Vault / Import Identity) |
| **SAK ID** | Own identities (cards with actions) + create wizard |
| **Encrypt** | M02 flow |
| **Decrypt** | M04 flow |
| **Vaults** | Vault card grid + inside-vault encrypted file browser |
| **Recipients** | Imported public identities: search, verify flow, groups/tags, import (file/QR/clipboard) |
| **Key Guardian** | Backup dashboard, create-backup wizard, restore wizard, recovery kit, recovery recipient setup |
| **Signatures** | Sign / verify flows + optional local history |
| **Security Audit** | Local-only checks: key storage status, backup freshness, unverified-contacts warning, auto-lock status, profile summary, threat-model link, and an honest "what SAKRYPT cannot protect against" panel |
| **Lattice Lab** | M10 |
| **Settings** | General (theme light/dark/auto, default output dir, history), Crypto (chunk size, Argon2 preset), Privacy (history sanitization, privacy-mode default), Updates (offline import of signed packages), Advanced (logs location, sanitized diagnostics export, reset app), About (version, licenses, crypto profile, "not yet independently audited" notice) |

Global UI: command palette (Ctrl+K) searching actions/identities/vaults; shortcuts Ctrl+E (encrypt), Ctrl+D (decrypt), Ctrl+L (lock all vaults); toasts; optional system tray with lock-all; custom minimal titlebar (drag regions, standard min/max/close behaviors) with native-frame fallback.

**Settings/history privacy:** operation history is local-only and sanitized by default (no original filenames, no paths). It can be disabled entirely in Settings.

---

# PART IV — DESIGN, UI/UX & MOTION (first-class deliverable)

> **Quality bar:** the finished app must feel like a top-tier commercial product — the polish level of Linear, Arc, or 1Password. Design, animation and interaction quality are graded deliverables, not decoration. A reviewer should open the app and say "this feels premium" within ten seconds.

## 12. Design language

**"Calm precision."** Premium, minimal, professional. A serious cryptographic instrument: quiet surfaces, generous whitespace, one accent color, purposeful motion. No unnecessary gradients, no glowing elements, no glassmorphism clutter, no dashboard-noise. Dark-first.

Principles:

1. **Content first** — chrome recedes; the user's files, keys and statuses are the hero.
2. **Hierarchy through typography and spacing**, not boxes and borders.
3. **One accent, used sparingly** — accent means "this is interactive/active", never "this is decoration".
4. **Security states are always legible** — verified/unverified/locked/unlocked/invalid must be distinguishable at a glance, by icon + color + label (never color alone).
5. **Honesty** — progress reflects real bytes; copy never overclaims; limitations are visible in the UI, not buried.

## 13. Design tokens (implement exactly as CSS custom properties)

### 13.1 Color — Dark theme "Graphite Night" (default)

| Token | Value | Use |
| --- | --- | --- |
| `--bg-base` | `#0B0E13` | App background |
| `--bg-raised` | `#11151C` | Sidebar, titlebar |
| `--bg-surface` | `#161B24` | Cards, panels |
| `--bg-inset` | `#0E1219` | Inputs, code blocks, well areas |
| `--bg-hover` | `#1B212C` | Hover state |
| `--border-subtle` | `rgba(255,255,255,0.06)` | Hairlines |
| `--border-default` | `rgba(255,255,255,0.10)` | Cards, inputs |
| `--border-strong` | `rgba(255,255,255,0.16)` | Focus-adjacent, emphasis |
| `--text-primary` | `#E9EDF3` | Body text |
| `--text-secondary` | `#9AA5B4` | Labels, secondary |
| `--text-muted` | `#64707F` | Placeholders, captions |
| `--accent` | `#2DD4BF` | Primary actions, active states |
| `--accent-hover` | `#45E0CD` | — |
| `--accent-pressed` | `#14B8A6` | — |
| `--accent-subtle` | `rgba(45,212,191,0.12)` | Selected backgrounds |
| `--text-on-accent` | `#06251F` | Text on accent buttons |
| `--success` / `--success-subtle` | `#34D399` / `rgba(52,211,153,0.12)` | Verified, complete |
| `--warning` / `--warning-subtle` | `#FBBF24` / `rgba(251,191,36,0.12)` | Unverified, caution |
| `--danger` / `--danger-subtle` | `#F87171` / `rgba(248,113,113,0.12)` | Invalid, tampered, destructive |

### 13.2 Color — Light theme "Daylight" (full parity, AA contrast)

`--bg-base #F7F9FB` · `--bg-raised #FFFFFF` · `--bg-surface #F1F4F8` · `--bg-inset #EDF1F6` · `--bg-hover #E8EDF3` · borders `rgba(15,23,32,0.08 / 0.12 / 0.20)` · `--text-primary #1A212B` · `--text-secondary #5A6674` · `--text-muted #8B96A3` · `--accent #0D9488` (darker for contrast) · semantic colors darkened to pass AA on light surfaces.

### 13.3 Typography

- **UI font:** Inter Variable, self-hosted woff2, latin subset, `font-display: swap`, preloaded. **Mono font:** JetBrains Mono (subset) — used for fingerprints, keys, hex, sizes, timings.
- Scale (rem-based, resizable): display 30/38 (h1 24, h2 20, h3 16) · body 14 · body-dense 13 (tables, lists) · caption 12 · mono 13. Line-height 1.5 body / 1.25 headings.
- `font-feature-settings: "tnum"` (tabular numerals) on all stats, progress numbers and fingerprints so digits never jitter.

### 13.4 Space, shape, depth

- 4 px spacing grid: 4, 8, 12, 16, 20, 24, 32, 40, 48, 64.
- Radius: controls 6 px, cards 10 px, modals 14 px, pills 999 px. Borders 1 px.
- Shadows (dark theme relies on borders + surface steps, shadows stay subtle): `--shadow-1: 0 1px 2px rgba(0,0,0,0.35)` (raised), `--shadow-2: 0 8px 24px rgba(0,0,0,0.45)` (popovers, modals).
- Focus ring: 2 px `--accent` outline, 2 px offset — always visible on keyboard focus.
- Icons: lucide-react, 1.5 px stroke, sizes 16/18/20/24. Lock, shield, key and fingerprint motifs are the product's visual identity.

## 14. Layout & navigation

- **Sidebar** (240 px, collapsible to a 64 px icon rail; state persisted): 11 sections in the order of §11, with the active-item indicator animating between items. Identity switcher pinned at the top of the sidebar (current SAK ID + avatar-initials), global "Lock all vaults" at the bottom.
- **Content area:** max-width 1200 px, centered, 32 px gutters; page header (title + description + primary actions) then content. Consistent 16/24 px vertical rhythm.
- **Custom titlebar:** minimal, integrates with the sidebar's raised surface; standard window controls (min/max/close) with correct behavior and hover states; graceful fallback to the native frame if custom decorations fail.
- Window: default 1440×900, minimum 960×640, remembered across sessions, crisp on per-monitor DPI (SVG everywhere, zero raster icons).
- **Command palette (Ctrl+K):** fuzzy-searches all actions, identities, vaults and destinations; keyboard-first; the power-user surface of the whole app.

## 15. Component inventory (build as a reusable kit in `apps/desktop/src/components`)

Buttons (primary/secondary/ghost/danger; hover/active/focus/disabled/**loading** states — loading keeps the width stable) · text inputs with inline validation · selects · segmented controls (mode pickers) with sliding active pill · modals (focus-trapped, Esc closes, backdrop click configurable) · toast system (success/warning/error/info; hover pauses auto-dismiss; progress-line affordance) · tabs · data tables / virtualized file lists · identity cards · fingerprint display (mono, grouped, copy button) · QR modal (export + scan-from-image import) · drag-drop zones · steppers (encryption flow) · progress surfaces (determinate bar + indeterminate shimmer variant; per-file rows with individual status icons) · badges (verified green / unverified amber / invalid red) · tooltips (rich, with "learn more" links into the offline docs viewer) · context menus · empty-state illustrations · skeleton loaders · banners (warning/locked/privacy notices) · settings rows (label + control + help text) · charts (Lattice Lab benchmarks: custom SVG/Canvas, no chart library).

Every component ships with: keyboard interaction, ARIA attributes, hover/focus/disabled states, light + dark styling, and reduced-motion behavior.

## 16. Motion & animation system

### 16.1 Principles

1. **Motion communicates, never decorates.** Every animation explains a state change, a spatial relationship, or gives feedback. Delete anything that only "looks cool".
2. **60 fps is mandatory.** Animate **only** `transform` and `opacity` (GPU-composited). Never animate layout properties (`width`, `height`, `top`, `left`). Use `will-change` sparingly and remove it after the animation.
3. **Fast and interruptible.** Nothing user-blocking exceeds 400 ms. New input wins over a running animation. No animation delays repeated actions.
4. **Physics, not linear time.** Ease-out for entrances, ease-in for exits, spring (slight overshoot) for a few playful moments only (vault lock, drag settle).
5. **Honest motion.** Progress bars track real bytes; never fake momentum on a stalled operation.
6. **Accessibility:** `prefers-reduced-motion` collapses every animation to ≤ 100 ms opacity fades (single global media-query override — implement once, centrally).

### 16.2 Motion tokens

```css
--dur-instant: 80ms;   /* press states, toggles */
--dur-micro:   120ms;  /* hovers, icon swaps */
--dur-standard: 200ms; /* panels, cards, toasts */
--dur-page:    260ms;  /* route transitions */
--dur-emphasis: 280ms; /* modals, reveals */
--dur-exit:    140ms;  /* exits are always faster than entrances */

--ease-enter:   cubic-bezier(0.16, 1, 0.3, 1);   /* decelerate: things arriving */
--ease-exit:    cubic-bezier(0.4, 0, 1, 1);      /* accelerate: things leaving */
--ease-standard: cubic-bezier(0.22, 1, 0.36, 1);
--ease-spring:  cubic-bezier(0.34, 1.56, 0.64, 1); /* playful overshoot */
```

### 16.3 Animation inventory (implement all; tune, don't skip)

| # | Element | Spec |
| --- | --- | --- |
| 1 | Route transition | Content fades + `translateY(8px)→0`, 260 ms `--ease-enter`; outgoing fades 140 ms; sidebar never animates (layout continuity anchor) |
| 2 | List/card stagger | Items fade + rise 8 px, 200 ms each, 35 ms stagger, capped at first 10 items (rest appear immediately) — total ≤ 350 ms |
| 3 | Dropzone active | Border color → `--accent`, subtle bg pulse, dashed-border marching-ants (`stroke-dashoffset` loop, 1.2 s linear); on drop: brief confirm flash |
| 4 | File row added | Slide-in from top 8 px + fade, 180 ms `--ease-spring` |
| 5 | Progress (encrypt/decrypt) | Bar fills via `transform: scaleX()` with 250 ms smoothing between throttled updates; speed/ETA/percentage count up in tabular numerals with zero layout shift; indeterminate = shimmer loop |
| 6 | Operation success | SVG checkmark stroke-draw 400 ms; summary stats count up 600 ms |
| 7 | Vault lock/unlock | Padlock shackle morph close/open 350 ms `--ease-spring`; card cover slides to locked state; on lock, contents blur-out 200 ms |
| 8 | Fingerprint reveal | On identity creation: groups appear with 40 ms stagger + soft glow settle; verify dialog shows a one-time scanning-line sweep on first open |
| 9 | Buttons | Hover bg 120 ms; active `scale(0.98)` 80 ms; focus ring fade 120 ms; loading spinner inline |
| 10 | Modals | Backdrop fade 160 ms + panel `scale(0.96→1)` + `translateY(12px→0)`, 220 ms `--ease-enter`; exit 140 ms |
| 11 | Toasts | Slide-up + fade 180 ms; dismiss fade 160 ms; hover pauses the auto-dismiss progress line |
| 12 | Command palette | Open: `scale(0.98→1)` + fade 180 ms; results re-render without layout jump |
| 13 | Sidebar collapse | Width 220 ms `--ease-standard`, labels fade; active indicator slides to new position (FLIP technique) |
| 14 | Segmented control | Active pill slides between options, 200 ms `--ease-spring` |
| 15 | Copy actions | Icon swaps to a check with 160 ms scale pop, reverts after 1.2 s |
| 16 | Errors | Invalid field shake ±3 px × 2 cycles, 240 ms; error banner slides down 180 ms |
| 17 | Skeleton loaders | Shimmer gradient 1.4 s loop; used for passively loaded data only — user-triggered actions get immediate optimistic feedback instead |
| 18 | Dashboard stats | Count-up 0→value, 600 ms ease-out, tabular numerals |
| 19 | Drag reorder (recipients) | Item lifts (shadow + `scale(1.02)`), siblings shift with 200 ms settle |
| 20 | Empty states | Illustration + text fade-in; gentle 2 px float loop (3 s) on the illustration (removed under reduced-motion) |
| 21 | Auto-lock countdown | Final 60 s: soft warning pulse on the tray/sidebar lock icon |
| 22 | Theme switch | 200 ms cross-fade, no white flash; persisted theme applied pre-paint (inline script) to avoid startup flash |

Implementation constraints:

- **CSS-first:** implement with CSS transitions/keyframes + tiny JS helpers (stagger, count-up, FLIP). Do NOT add animation libraries (GSAP, Framer Motion) unless a required effect is impossible in CSS; if added, justify in an ADR and code-split it.
- Progress events arrive ≤ 10 Hz from Rust (§5 P9); the UI smooths visually, never polls.
- JS-driven animations use `requestAnimationFrame` only; never `setInterval`.
- Virtualize any list over 100 rows (react-window or custom) — 10,000 files scroll at 60 fps (§5 P7).

## 17. Interaction & feedback rules

- **100 ms rule:** every click produces a visible state change within 100 ms, even while the real work continues async (optimistic UI where safe; rollback on failure).
- Every button has hover / active / focus / disabled / loading states. Loading states keep layout stable (no jumping).
- Destructive actions (delete identity, delete vault, overwrite) use confirm modals with the consequence spelled out; identity deletion additionally requires typing the identity name.
- Full keyboard operability: Tab order is sane, lists support arrow keys, Esc closes overlays, Enter confirms; the command palette makes every feature reachable without the mouse.
- Drag & drop is context-aware app-wide: dropping files on the Encrypt page queues them; dropping a `.sak` on the Decrypt page opens it; dropping on the window elsewhere routes by file type with a toast hint.
- Tooltips explain crypto terms (fingerprint, KEM, signature, Argon2id) at first use, with "learn more" opening the bundled offline docs viewer.
- Copy tone: plain, calm English. No marketing hype, no jargon without explanation, honest about limitations ("strong against today's computers — no software can promise perfection").

## 18. States (every screen ships all four)

- **Empty:** distinct first-run empty (with CTA) vs. truly-empty (e.g. "no recipients yet — import a public identity to get started", with the import button inline).
- **Loading:** skeletons for passively fetched data; spinners only inside buttons; never a full-page block for background work.
- **Error:** recoverable (retry button) vs. fatal (guidance + sanitized diagnostics export); errors always say what happened and what the user can do.
- **Partial:** multi-file operations show a per-file failure summary with continue/retry — one locked file never fails the whole job silently.

## 19. Theming, accessibility & responsiveness

- Dark (default) / Light / Auto-follow-OS, instant switching, persisted; both themes AA-compliant (WCAG 2.1: 4.5:1 body text, 3:1 UI components).
- Accessibility: full ARIA on custom widgets; `aria-live="polite"` for toasts and job completion; visible focus everywhere; minimum hit target 32×32 px (36 preferred); color never the sole carrier of meaning; text scales with OS settings (rem).
- Responsive from 960 px to ultrawide: single column of cards reflows to a grid at ≥ 1280 px; tables horizontally scrollable within their card at minimum width; nothing clips at 960×640.

## 20. Onboarding & first-run experience

Four-step wizard, skippable but memorable: 1) Welcome + philosophy ("Your files. Your keys. Your control." + what SAKRYPT does NOT do) 2) Create your first SAK ID — plain-English explanation of the two keypairs, name field, animated generation, fingerprint reveal 3) Backup nudge — create the recovery kit now or "later" (a persistent amber banner on the dashboard remains until a backup exists) 4) Done — three spotlights pointing at Encrypt, Decrypt, Vaults.

The wizard must never block: an impatient user can Esc out at any point and land on a functional dashboard with the empty states of §18.

---

# PART V — ENGINEERING

## 21. System architecture

```
┌─────────────────────── apps/desktop (Tauri 2 · WebView2) ────────────────────────┐
│  React 18 + TypeScript UI — screens, state (Zustand), flows, validation        │
│  (ZERO cryptographic code in the webview — ever)                               │
│        │  typed Tauri commands (invoke)            ▲  events (listen, ≤10 Hz) │
│  src-tauri (thin Rust layer) — commands, events, window/tray, DPAPI, timers    │
│        │                                                                       │
│  crates/sakrypt-core — ALL cryptography: identities, PQ KEM/DSA, secretstream, │
│  HKDF/AES-KW/Argon2id, .sak container, streaming engine, vault format, storage │
│        │                                                                       │
│  ml-kem · ml-dsa · libsodium · argon2 · hkdf · aes-kw · rusqlite (SQLite)      │
│  OS RNG · Windows DPAPI / Credential Manager · filesystem                       │
└────────────────────────────────────────────────────────────────────────────────┘
```

- **Job model:** every long operation (encrypt/decrypt/vault/backup) is a job with a unique ID, runs as an async task in Rust with a cancellation token, and emits throttled progress events `{jobId, phase, bytesDone, bytesTotal, currentFile, speedBps, etaMs}`. The UI can list and cancel jobs.
- **Concurrency:** parallelize across files (rayon, cores − 1); a single huge file remains one sequential stream. Never parallelize chunks of one file (ordering/auth).
- **Startup:** lazy module init, no network, theme applied pre-paint, dashboard interactive within the P2 budget.

## 22. Repository structure

```
sakrypt/
├── README.md · LICENSE · CONTRIBUTING.md · SECURITY.md · CHANGELOG.md · PROMPT.md
├── docs/
│   ├── architecture.md          # system + data-flow diagrams, job model
│   ├── cryptographic-design.md  # PQ1 profile, key hierarchy, RFC 9936 mapping, ADRs
│   ├── threat-model.md          # addressed threats + out-of-scope threats
│   ├── file-format.md           # byte-level .sak spec + canonicalization rules
│   ├── key-management.md        # key lifecycle, DPAPI storage, backup/recovery
│   ├── offline-operation.md     # offline guarantees + offline update design
│   ├── security-limitations.md  # honest limits, what is NOT protected
│   ├── dependencies.md          # pinned versions, licenses, evaluation notes
│   ├── benchmarks.md            # criterion results, chunk-size tables, startup/RAM
│   └── decisions.md             # ADR log for every judgment call
├── apps/desktop/
│   ├── src/                     # React TS: components/ pages/ layouts/ hooks/ stores/ styles/ services/
│   └── src-tauri/               # thin command layer: main.rs, commands/, state.rs
├── crates/sakrypt-core/         # the crypto engine (lib.rs + cli.rs test harness)
├── packages/shared/             # IPC contract: TS types + zod schemas mirroring Rust types
├── research/lattice-lab/ + simulations/ + benchmarks/
├── tests/                       # unit/ integration/ interoperability/ fuzz/ test-vectors/ e2e/
└── assets/                      # icons/ branding/ fonts/ (self-hosted)
```

The three most important docs are `cryptographic-design.md`, `threat-model.md` and `file-format.md` — anyone must be able to inspect the project and understand exactly how the cryptography works.

## 23. IPC & error contracts

- `packages/shared` defines every command's request/response types; Rust serializes the same shapes (serde); zod validates at the TS boundary. Breaking changes to the contract fail CI (type-sync test).
- Errors cross IPC as a typed enum: `SakError { code, message (user-safe), detail (safe) }` with codes such as `E_FORMAT_VERSION`, `E_PROFILE_UNSUPPORTED`, `E_AUTH_FAILED`, `E_KEY_INELIGIBLE`, `E_DISK_SPACE`, `E_CANCELLED`, `E_VAULT_LOCKED`, `E_IO`. Never include key material, passphrases, or secret-derived data in any error, log, or IPC payload.
- Commands are thin: parse → call `sakrypt-core` → map result. No business logic in the Tauri layer (§4.1).

## 24. Local data storage

- SQLite (WAL, via rusqlite, migrations built-in): `identities` (metadata only), `contacts` (imported public identities + trust state), `vaults` (index/usage), `operations` (optional, sanitized history), `settings`, `backup_registry`. **No plaintext secrets in SQLite — ever.**
- Private keys: DPAPI-encrypted blobs under the app data directory, optionally Argon2id-layered; documented implication: DPAPI binds to the Windows user account, so recovery kits are the cross-machine path (state this in `key-management.md` and in the UI).
- History default: record operation type, timestamp, size, outcome — no filenames, no paths. User opt-in for names, or disable history entirely.

## 25. Testing & quality gates

| Test (all mandatory) | Implementation |
| --- | --- |
| Round-trip | All modes × sizes (0 B, 1 B, 1 MiB, 2 GiB sparse) encrypt→decrypt equality |
| Known-answer | NIST ACVP KATs for ML-KEM/ML-DSA; libsodium secretstream vectors; RFC 5869 HKDF; RFC 3394 AES-KW; RFC 9106 Argon2 |
| Tampering | Flip bytes in every container region — every mutation must fail |
| Wrong key | Non-recipient identity refused cleanly with `E_KEY_INELIGIBLE` |
| Recipient isolation | Each of N=5 recipients decrypts independently; N+1th fails |
| Signatures | Valid / tampered / foreign-signer / unsigned-expected cases |
| Truncation & reordering | Cut at chunk boundaries ± 1 byte; swap chunks — all detected |
| Large-file memory | ≥ 10 GB sparse file: peak RSS delta ≤ 96 MB (assert) |
| Crash recovery | Kill at 25/50/75% (test harness): never a falsely-valid output; next-launch sweep works |
| Parser fuzzing | `cargo-fuzz` on the container parser; ≥ 30 min CI run + committed regression corpus |
| Offline | E2E with all egress blocked; any network attempt = failure |
| Backup & restore | Round-trip into a fresh profile directory ("second machine") |
| UI/E2E | vitest units; Testing Library components; Playwright smoke: onboarding → identity → encrypt → decrypt → vault lock |

Coverage gates (CI-enforced): `sakrypt-core` ≥ 90% lines, UI stores/services ≥ 70%. A failing crypto test is always a release blocker. Performance tests: criterion suite + startup timing + the P-budget table of §5 re-measured and reported at every release.

## 26. Build, packaging & release engineering

- Target: **Windows 10/11 x64.** Toolchain: Node LTS + pnpm, Rust stable via `rust-toolchain.toml`, `Cargo.lock` committed, `--locked` builds in CI.
- `tauri build` produces: **NSIS installer** (≤ 25 MB, P1) + **portable .zip** (runs from a USB drive; document the key-storage tradeoff of portable mode in the README).
- Code signing: wire up `signtool` behind an env-provided certificate; graceful no-op in CI when absent; document how the owner plugs in a cert.
- Reproducible builds: pinned toolchains + lockfiles; document the exact build steps so a third party can rebuild and compare.
- Versioning: SemVer; the launch-ready release is **v1.0.0**, tagged with generated release notes; `CHANGELOG.md` maintained from the first commit.
- Uninstaller: preserves user data (keys, vaults) by default and says so explicitly, with an "also remove all data" option.
- GitHub Actions: lint (fmt, clippy `-D warnings`, eslint, `tsc --strict`) → tests → build → bundle artifacts; release job on tags. License: MIT unless the owner specifies otherwise — record the choice in `docs/decisions.md`.

## 27. Required documentation (ships with the code, not after it)

Each `docs/` file from §22 with real content written alongside the corresponding milestone — architecture diagrams, the byte-level format spec, the threat model (including the out-of-scope list from §7), key-management flows, the offline guarantee, honest security limitations, dependency inventory, and benchmark tables. The README covers: what SAKRYPT is, install, quick-start (two-computer USB scenario), security notes, build-from-source, and a prominent "experimental / not yet independently audited" notice until an external review exists.

---

# PART VI — EXECUTION

## 28. Milestones — build in this order

| Phase | Scope | Definition of done |
| --- | --- | --- |
| **0. Scaffold & design system** | Monorepo, Tauri+React+Vite boots, CI green, design tokens, base component kit, app shell (sidebar, titlebar, palette, theming, motion tokens) | App runs dark/light at 60 fps; budgets P1/P2/P10 measured and recorded |
| **1. Crypto core** | `sakrypt-core`: identities (ML-KEM/ML-DSA), secretstream, KEM+HKDF+AES-KW envelope, Argon2id, hashing; CLI harness | All KATs green; round-trip tests green; criterion baselines recorded |
| **2. SAK ID system** | Key storage (DPAPI), export/import (file/QR/clipboard), fingerprints, multiple identities, backup/restore | Identity screens functional; `.sakpub` round-trips between two profile dirs |
| **3. Sharing engine** | Three modes, multi-recipient, signatures, decryption | Two-"machine" integration test: A encrypts for B offline, B decrypts; non-recipient refused |
| **4. Container & large files** | Full `.sak` v1 format, streaming, crash safety, fuzz corpus, benchmarks | 10 GB RSS assertion; kill-at-% tests green; format doc complete with test vectors |
| **5. Full desktop UI** | All screens, onboarding, command palette, shortcuts, drag-drop, complete motion system | Playwright smoke E2E green; design review against Part IV passes |
| **6. Vaults & Key Guardian** | Vault create/lock/auto-lock/integrity; recovery kits, staleness, recovery recipient; Security Audit screen | Vault leak-scan test green; restore-on-fresh-machine test green |
| **7. Lattice Lab & polish** | Visualizations, LWE demos, benchmarks, research notes; motion/perf polish pass; re-measure every §5 budget | Lab runs 60 fps code-split; all P-budgets met with recorded numbers |
| **8. Hardening & release** | Fuzz campaign, full §25 matrix, docs complete, installer + portable + CI release job | v1.0.0 tagged; master checklist (§30) fully green |

Rules: the app stays runnable at every phase boundary; write the docs for a phase during that phase; re-run the §5 benchmark table at the end of phases 0, 5, 7 and 8 and store the results in `docs/benchmarks.md`.

## 29. Working method & code standards

- Conventional commits (`feat:`, `fix:`, `test:`, `docs:`, `perf:`); small, reviewable increments; main branch always green.
- TypeScript strict, `any` banned by ESLint; Rust: clippy clean at `-D warnings`, no `unwrap`/`expect` on production paths (tests exempt), `Result` propagation everywhere, `unsafe` only in audited FFI wrappers with safety comments.
- Every deviation from this document = an ADR in `docs/decisions.md` (context → options → decision → consequences).
- Comments explain *why*, not *what*. No dead code, no commented-out blocks, no TODOs in the final deliverable.
- Final report must include: delivered-features checklist against §10/§11, real test output summary, real benchmark table (§5), known limitations, and every assumption made.

## 30. Launch-ready master checklist (the final gate)

The project is launch-ready only when ALL are true:

1. All ten modules (M01–M10) feature-complete per their acceptance criteria.
2. All eleven navigation sections implemented with empty/loading/error states.
3. Rust boundary respected (§4.1) — Rust ≤ ~25% of code, zero crypto in the webview.
4. All §5 performance budgets measured and met, with numbers in `docs/benchmarks.md`.
5. Full §25 test matrix green, including KATs, fuzz corpus, 10 GB memory assertion, crash-recovery and offline-egress tests.
6. Two-disconnected-computers USB scenario passes end-to-end (public identity + `.sak` package exchange).
7. Installer ≤ 25 MB + portable zip build cleanly in CI; v1.0.0 tagged with release notes.
8. Dark + light themes AA-compliant; full keyboard operability; reduced-motion support.
9. Complete motion inventory (§16.3) implemented and verified at 60 fps.
10. Onboarding wizard, command palette, shortcuts, drag-drop, auto-lock all working.
11. `docs/` complete (§27), including honest `security-limitations.md`.
12. No `TODO`, no placeholders, no stub screens, no mock data anywhere in the shipped app (`grep` verifies clean).
13. `SECURITY.md`, `CONTRIBUTING.md`, `CHANGELOG.md`, `LICENSE` present; repo structure matches §22.
14. Uninstaller behavior verified; portable mode documented.
15. The app never makes a network request — verified in tests and stated in the README.

## 31. Technical references

| Reference | Why it matters |
| --- | --- |
| [NIST FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) | ML-KEM key establishment |
| [NIST FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) | ML-DSA digital signatures |
| [RFC 9936](https://www.rfc-editor.org/rfc/rfc9936.html) | ML-KEM in CMS — multi-recipient envelope conventions |
| [NIST SP 800-227](https://csrc.nist.gov/pubs/sp/800/227/final) | Secure use of key-encapsulation mechanisms |
| [Libsodium Secretstream](https://libsodium.gitbook.io/doc/secret-key_cryptography/secretstream) | Authenticated large-file streaming |
| [NIST Digital Signatures](https://csrc.nist.gov/Projects/digital-signatures) | Digital signature principles |
| [Tauri 2 documentation](https://v2.tauri.app/) | Desktop shell, commands, events, security config |

Track FIPS 203/204 errata over time rather than freezing an interpretation of the standards; note this duty in `SECURITY.md`.

## 32. Kickoff

Read this document once more end-to-end, then begin **Phase 0** immediately. Build SAKRYPT — Project 1179 — to the standard described here: fast, lightweight, offline, beautiful, and honest. Your files. Your keys. Your control.



