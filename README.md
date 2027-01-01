# vaultwarden-server

Run stock upstream [Vaultwarden](https://github.com/dani-garcia/vaultwarden) (`1.38.0`, including full file attachments & file Sends) on **Google Cloud Run Starter Tier** (`--base-image=osonly24`, `--max=1`, `--no-cpu-boost`) with a **2-doc Firestore CAS pointer + zero-trust AEAD Google Drive** store, a formally verified **Verus** kernel, **100% mutation-tested** proofs and runtime, **Rust 1.101.0**, and a hermetic **Nix 2.36.1** flake.

## Architecture

- **Firestore (2 IAM-locked documents, deny-all `firestore.rules`):**
  - `vw/auth` — Drive OAuth credentials (written once by `deploy` via local PKCE loopback on non-sensitive `drive.appdata`; zero secrets in Cloud Run env vars; omitted for keyless Workspace Shared Drives).
  - `vw/head` — Single atomic CAS pointer (`currentDocument.updateTime`) holding monotonic `epoch`, auto-lock state, 256-bit AES-256-GCM `dek`, inlined `rsa_key.pem` & `config.json`, active `db_id`, 3-generation `prev_db_ids` rollback ring, and `blobs` map.
- **Google Drive (`appDataFolder` 15 GiB free, or keyless Workspace Shared Drive):**
  - Immutable, split-key AEAD-encrypted (`graviola` `AES-256-GCM`, 17-byte authenticated header `VWD1 | flags | epoch | seq`) blobs — Google Drive never sees plaintext SQLite schema, emails, or attachments.
  - `db.sqlite3` is LZ4-compressed (`lz4_flex`) only when strictly smaller (`should_compress`); binary attachments & Sends skip compression.
  - **2-request cold start:** 1 Firestore `batchGet` (`vw/auth` + `vw/head`) + 1 Drive `GET` (`db_id`), materializing **0-byte stubs** for `attachments/*` and `sends/*`.
  - **Zero-FUSE lazy hydration:** Downloads (`GET /attachments/<cid>/<fid>?...` and `/api/sends/<sid>/<fid>?...`) coalesce concurrent readers, hydrate atomically on demand, let Vaultwarden enforce native HMAC/JWT auth, and swap back to 0-byte stubs once the response stream drops (`http_body_util::BodyExt::map_frame`). Uploads, deletes, and expired Sends require zero route/SQLite parsing.
- **Modules:**
  - [`crates/vw-core/src/lib.rs`](crates/vw-core/src/lib.rs) — Pure Verus-verified kernel (`61 verified, 0 errors`, all executable functions top-level `#[verus_spec]`): shared framing/path constants (`FRAME_MAGIC`, `BLOB_ROOTS`, route prefixes), monotonic `next_epoch`, injective 96-bit nonce `make_nonce`, authenticated header `encode_header` / `decode_header` roundtrip, `should_compress`, 256 KiB-aligned `resumable_chunk_end` + `DEFAULT_RESUMABLE_CHUNK`, `prune_count`, `should_sweep_orphans`, monotonic `transition_lock`, and path-traversal-proof `is_valid_blob_key` / `blob_key_from_path`.
  - [`src/http.rs`](src/http.rs) — Unified zero-`reqwest`, zero-C HTTP/1.1 + HTTP/2 client (`hyper`, `hyper-rustls`, `rustls-graviola`, `webpki-roots`), hoisted `TokenCache` / `BearerAuth` / `OAuthCreds`, `form_encode`, `HttpError::from_status`, and shared Google API endpoint constants.
  - [`src/crypto.rs`](src/crypto.rs) — Zero-new-crypto-dep `graviola` AES-256-GCM + SHA-256 + CSPRNG + zero-copy uncompressed `lz4_flex` framing.
  - [`src/firestore.rs`](src/firestore.rs) & [`src/drive.rs`](src/drive.rs) — 2-RPC Firestore (`batchGet` + CAS `commit`, shared `regional_origin`) & Drive v3 (`multipart` ≤ 5 MiB, 256 KiB-aligned `resumable` > 5 MiB, `alt=media`, idempotent `DELETE`, periodic orphan GC) delegating auth to `BearerAuth`.
  - [`src/store.rs`](src/store.rs) & [`src/proxy.rs`](src/proxy.rs) — Concurrent refcounted `BlobHydrator`, single-path CAS rollback cleanup, 3-step backup ring, `SIGTERM` final sync, and first-user auto-lock respawn.
  - [`src/bin/deploy.rs`](src/bin/deploy.rs) — One-shot deployer: builds static musl `server`, extracts Vaultwarden + `web-vault` from GHCR, provisions Firestore + deny-all rules (embedded from repo files via `include_str!`), runs one-shot PKCE loopback OAuth into `vw/auth` (or uses `DRIVE_FOLDER_ID`), and deploys to Cloud Run Starter Tier.

## Hermetic Verification & Reproducible Builds (Nix 2.36.1 + Rust 1.101.0)

```bash
# Offline sandboxed verification: Verus proofs + Clippy (-D warnings) + full test suite (incl. Vaultwarden 1.38.0 E2E)
nix flake check

# Build stripped release binaries (server + deploy)
nix build

# Build static-pie x86_64-unknown-linux-musl server (zero glibc, 1-path runtime closure)
nix build .#server-static

# Prove bit-for-bit reproducibility (Cargo trim-paths = "object" + Nix sandbox)
nix build --rebuild .#server-static
```

## Mutation Testing (Both Z3 SMT & Runtime Oracles)

Inside `nix develop`:

```bash
# 1. Verus Z3-oracle mutation testing on vw-core (182 tested: 180 caught, 2 unviable, 0 missed)
./scripts/verus-mutants

# 2. Full workspace runtime-test mutation testing (468 tested across vw-core + vw-run, 0 missed)
cargo mutants --workspace --jobs 4
```

## One-Shot Cloud Run Deploy

```bash
# Personal 15 GiB Google Drive (appDataFolder — non-sensitive scope, publish OAuth Audience -> Production)
nix develop -c cargo run --release --bin deploy -- --oauth-json client_secret.json [optional-domain]

# Or keyless Google Workspace Shared Drive (grant Cloud Run SA Content Manager on the Shared Drive)
DRIVE_FOLDER_ID=<folder-id> nix develop -c cargo run --release --bin deploy [optional-domain]
```
