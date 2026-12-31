# vaultwarden-server

Run stock upstream [Vaultwarden](https://github.com/dani-garcia/vaultwarden) on **Google Cloud Run Starter Tier** (`--base-image=osonly24`, `--max=1`, `--no-cpu-boost`) with **64 KiB SQLite-over-Firestore** persistence, a formally verified **Verus** storage kernel, **100% mutation-tested** proofs and runtime, **Rust 1.101.0**, and a hermetic **Nix 2.36.1** flake.

## Architecture

- **`crates/vw-core`** — Pure, zero-IO kernel formally verified with **Verus `0.2026.12.27`** (`42 verified, 0 errors`, all 13/13 executable functions exposed as top-level `#[verus_spec]` functions on stable Rust):
  - 64 KiB SQLite header seed & power-of-two header parsing (`parse_header`, `calc_page_count`)
  - Fast-path change-counter skip (`should_skip_sync`), SIMD page diffing (`slice_differs`, `diff_page_indices`), and stale page pruning (`stale_page_range`)
  - Bi-directionally verified page hydration (`place_hydrated_page`), Firestore doc path classification (`classify_doc_name`), and monotonic auto-lock transitions (`transition_lock`)
- **`src/http.rs`** — Unified zero-`reqwest`, zero-C HTTP/1.1 + HTTP/2 client on `hyper` + `hyper-util` + `hyper-rustls` + formally verified post-quantum **`rustls-graviola`** + embedded `webpki-roots` (`TCP_NODELAY`, timeouts, RFC 3986 percent-encoding, safe cross-host redirect header stripping).
- **`src/firestore.rs` & `src/store.rs`** — Streaming page-by-page hydration (`list_each` + zero-fill-free `decode_vec`), pre-formatted `Arc<str>` Bearer token caching, and single-buffer JSON + direct SIMD `base64::Engine::encode_string` atomic commits with optimistic locking (`currentDocument.updateTime`) and O(1) `mem::swap` shadow updates.
- **`src/proxy.rs` & `src/main.rs`** — Zero-copy streaming reads (`GET`/`HEAD`/`OPTIONS`), serialized atomic write → Firestore sync → first-user auto-lock respawn, and single-`RwLock` graceful shutdown draining both reads and writes.
- **`src/bin/deploy.rs`** — One-shot deployer that concurrently compiles a static musl `server`, extracts stock Vaultwarden + `web-vault` from GHCR (`--exclude=*.map`), provisions Firestore Enterprise + deny-all `firestore.rules`, and deploys via `gcloud alpha run deploy --no-build --base-image=osonly24 --run-upload`.

## Hermetic Development & Verification (Nix 2.36.1 + Rust 1.101.0)

```bash
# Offline sandboxed verification: Verus proofs + Clippy (-D warnings) + all 17 tests (incl. Vaultwarden 1.38.0 E2E)
nix flake check

# Build stripped release binaries (server + deploy)
nix build

# Build 3.4 MiB static-pie x86_64-unknown-linux-musl server (zero glibc, zero /nix/store runtime closure)
nix build .#server-static

# Prove bit-for-bit reproducibility (Cargo trim-paths = "object" + Nix sandbox)
nix build --rebuild .#server-static

# Enter reproducible dev shell (Rust 1.101.0, Nix 2.36.1, Verus, cargo-mutants, Vaultwarden)
nix develop
```

## Full Mutation Testing (Both Z3 SMT & Runtime Oracles)

Inside `nix develop`:

```bash
# 1. Verus Z3-oracle mutation testing on vw-core (all 13/13 functions, 0 missed)
./scripts/verus-mutants

# 2. Full workspace runtime-test mutation testing (0 missed)
cargo mutants --workspace --jobs 4
```

## One-Shot Cloud Run Deploy

```bash
nix develop -c cargo run --release --bin deploy [optional-domain]
```
