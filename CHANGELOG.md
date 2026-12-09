# Changelog

All notable changes to this project are documented here. Format loosely
follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [1.0.2] - 2026-12-09

Patch release: completes the RustCrypto signature-3 migration, removes the
stale `slh-dsa` 0.1 / `signature` 2.x pin and unused dependencies, and lets
tag-triggered releases publish directly. No public API changes; the full
workspace test suite passes.

### Changed

- **RustCrypto**: `rand` 0.8.8 → 0.10.5 and `slh-dsa` 0.1.0 → 0.2.0 in
  `smp-pqc-core`/`smp-pqc-bench`. `slh-dsa` 0.2.0 moves to the signature 3 /
  digest 0.11 / sha2 0.11 / rand_core 0.10 stack that `ml-dsa` 0.1.2 already
  used, so the two Dependabot PRs (#61 rand, #62 slh-dsa) are now coordinated
  and landed together instead of as incompatible halves.
- Removed the `signature = "=2.3.0-pre.4"` pin and the direct `signature`,
  `rand_core`, and `thiserror` dependencies from `smp-pqc-core` (the signature
  traits are re-exported by `slh-dsa`, `thiserror` was unused, and `rand_core`
  is pulled transitively by `rand` 0.10).
- **Code**: `rand::thread_rng()` → `rand::rng()` in
  `smp-pqc-core/src/sig.rs`, `examples/dudect_slh_dsa_sign.rs`, and the
  `smp-pqc-bench` signature benchmark; dropped obsolete `slh-dsa` signature
  imports (`Keypair`, `Verifier`) that 0.2.0 no longer needs.

### Fixed

- The `github-pages` environment now allows `v*` tag refs, so tag-triggered
  releases publish without a `workflow_dispatch` from main. The publish
  workflow's comment documents this. (The repository-level
  `CARGO_REGISTRY_TOKEN` is still the older token; the environment secret is
  the current one.)
- Dependabot PRs #61 and #62 are superseded by this release's dependency
  update.

## [1.0.1] - 2026-12-09

Patch release: dependency upgrades across the RustCrypto, TLS/SSH, and async
ecosystem, plus cleanup of now-stale deny/tooling configuration. No public
API changes; the full workspace test suite passes on the new dependency
versions.

### Changed

- Bumped `[workspace.package].version` to `1.0.1` (every crate inherits it)
  and the matching path-dependency pins in `smp-pqc-cli/Cargo.toml` to
  `1.0.1`.
- **RustCrypto**: `ml-dsa` 0.1.1 → 0.1.2 and `ml-kem` 0.3.2 → 0.3.7 in
  `smp-pqc-core`/`smp-pqc-bench`; `proptest` 1.11.0 → 1.12.0.
- **Networking**: `russh` 0.65.0 → 0.66.1 and `ssh-key` 0.7.0-rc.11 →
  0.7.0-rc.13 in `smp-pqc-network` (including its dev-dependency);
  `rustls` 0.23.43 → 0.23.48, `rcgen` 0.14 → 0.14.12, and `tokio`
  1.53.1 → 1.54.1.
- **Serialization / inventory**: `toml` 1.1 → 1.2.3 and `uuid` 1.24.0 →
  1.29.3 in `smp-pqc-cli`/`smp-pqc-inventory`.
- **Lockfile refresh**: transitive dependencies updated within their existing
  semver requirements, including `rsa` 0.10.0-rc.18 → 0.10.0,
  `pkcs1` 0.8.0-rc.4 → 0.8.0 and `spki` 0.8.0 → 0.8.1,
  `sha2` 0.11.1 → 0.11.3, `zerocopy` 0.8.55 → 0.8.66,
  `zeroize` 1.9.1 → 1.9.2, `serde` 1.0.229 → 1.0.230, and the
  `ssh-key` 0.7.0-rc.13 chain (`ssh-cipher`/`ssh-encoding` 0.4.0-rc).
- **Deliberately not bumped**: `slh-dsa` 0.1.0 and the `signature
  =2.3.0-pre.4` pin. `slh-dsa` 0.2.0 moves to the signature 3 / digest 0.11
  / sha2 0.11 ecosystem -- a coordinated RustCrypto major migration, not a
  patch bump. (`ssh-key` 0.7.0 final is also published, but `russh` 0.66.1
  pins `=0.7.0-rc.13`, so switching would duplicate `ssh-key` in the graph.)
  The pin rationale is documented in `smp-pqc-core/Cargo.toml`.
- **cargo-deny**: removed three stale ignore entries that the dependency bump
  made unmatchable (`RUSTSEC-2023-0071` via rsa 0.10.0, the chrono advisory
  now that russh 0.66 dropped chrono, and `RUSTSEC-2026-0620` now that
  curve25519-dalek resolved to 5.1.0 outside the affected range).
  `cargo deny check` is warning-free.

### Fixed

- Corrected stale `russh` 0.62 references in the root README,
  `.github/README.md`, `smp-pqc-network/README.md`, and
  `docs/threat-model.md` to 0.66.1.
- Corrected stale MSRV references (`1.88.0` → `1.89.0`) in the root
  `Cargo.toml` comment and the `justfile` `msrv` recipe, which now match
  `[workspace.package].rust-version`.

## [1.0.0] - 2026-07-31

First stable release. No breaking API changes from 0.2.0 -- this release is
about hardening the release process and developer experience around the
functionality 0.2.0 already shipped, not new cryptographic surface.

### Added

- **Enforced coverage thresholds**: the `coverage` CI job now actually fails
  the build below a real floor instead of just generating a report nobody
  gates on. Split into two per-crate checks (`smp-pqc-core` >= 90% lines/
  functions, `smp-pqc-cli` >= 90% lines / 80% functions) rather than one
  combined threshold, because the two crates were at very different
  coverage levels -- see the "Fixed" section below for the corrected
  README claim this replaces, and for how `smp-pqc-cli` closed most of
  that gap.
- **New `smp-pqc-cli` tests** closing the coverage gap noted above:
  `CliConfig::load` unit tests (valid TOML, missing file, invalid TOML --
  previously untested entirely); `verify-all` integration tests (plain,
  and with `--bench --scan --inventory`, covering `run_verify_all` and
  `run_sig_tests_with_large_stack` -- previously 0% covered despite
  `verify-all` being documented as "a meta-command for CI integration");
  a `scan quic` unreachable-host test mirroring the existing TLS/SSH ones;
  and end-to-end `--config <toml>` tests (which is how the bug directly
  below was found).
- **Pinned MSRV** (`rust-version = "1.88.0"` in `[workspace.package]`),
  verified locally (`cargo +1.88.0 build/test --workspace --all-targets
  --locked`) and checked on every push via a new `msrv` CI job. The floor is
  set by `criterion`/`time`'s own MSRV, not this workspace's code.
- **`cargo-deny` supply-chain gate** (`deny.toml`, `cargo-deny` CI job):
  checks every dependency against the RustSec advisory database, license
  compliance, and unexpected registries/git sources on every push. Three
  advisories are explicitly ignored with documented justification (two
  dev-only-via-`dudect-bencher` unmaintained-crate advisories that never
  reach a published crate's dependency graph; one transitive `rsa` timing
  side-channel advisory via `russh`/`ssh-key` that isn't exploitable through
  `scan ssh`'s client-only usage) -- see `docs/threat-model.md`'s new
  "Supply-chain / dependency advisories" section.
- **GitHub contributor scaffolding**: bug report / feature request issue
  templates (`.github/ISSUE_TEMPLATE/`), a PR template
  (`.github/PULL_REQUEST_TEMPLATE.md`), and `CODEOWNERS`.
- **`justfile`**: wraps the common dev commands (`build`, `test`, `fmt`,
  `clippy`, `doc`, `deny`, `coverage`, `msrv`, `fuzz`, `lean`, `dudect`,
  `package-check`, `release-check`) that previously only existed as
  scattered CI/README/RELEASING.md snippets.
- **`.editorconfig`** and an explicit **`rustfmt.toml`** (pins `edition =
  "2021"` for rustfmt's own inference; otherwise all defaults -- verified to
  produce zero formatting diff against the existing tree).
- **README badges**: CI status, Codecov, crates.io version, docs.rs, MSRV,
  license.

### Changed

- **`SECURITY.md`**: replaced the non-functional placeholder email
  (`security@smp-pqc-testkit.example.com`) with GitHub's private
  vulnerability reporting flow, which doesn't require a maintainer email
  inbox at all.
- Bumped `[workspace.package].version` to `1.0.0` (every crate inherits it);
  updated `smp-pqc-cli`'s path-dependency version pins to match.

### Fixed

- **Stack overflow in `smp-pqc test sig`**: the direct `test sig <algo>`
  command path called `sig::run()` on the main thread with no large-stack
  wrapping, unlike `verify-all`'s dedicated 16MB-stack worker thread added
  in 0.2.0. Reproduced a real overflow running `smp-pqc test sig
  ml-dsa-65 --iterations 3 --report json` under rustc 1.88.0 (the default
  toolchain's codegen happened not to trip it, which is why this wasn't
  caught before -- not evidence the bug wasn't there). Extracted a shared
  `run_on_large_stack` helper and applied it to both call sites.
- **Corrected an inflated coverage claim, then closed most of the real
  gap**: the README stated "95%+ line coverage / 95%+ function coverage
  across `smp-pqc-core` + `smp-pqc-cli`", which was never true for
  `smp-pqc-cli` -- measured coverage was ~95%+ for `smp-pqc-core`
  (kem.rs/sig.rs) but only ~60-65% for `smp-pqc-cli` (main.rs/config.rs).
  Writing the tests described above brought `smp-pqc-cli` to 95%+ lines /
  85%+ functions (`config.rs` is now 100%); the remaining gap is
  specifically SSH/QUIC's "handshake succeeded but didn't negotiate PQC"
  branches, which need a local test server neither protocol has yet
  (unlike `scan tls` -- see `docs/threat-model.md`). The README's Status
  section and the CI coverage gate above now both reflect these real
  numbers.
- **`--config <toml>` was completely non-functional for every field it
  claims to configure** (`iterations`, `report`, `timeout_secs`; `output`
  was the one exception). Root cause: `iterations`/`report`/`timeout_secs`
  all had a clap `default_value_t`, so the CLI parser always produced
  `Some(value)` for them regardless of whether the flag was actually
  typed -- `CliConfig::merge_with_cli`'s own CLI-then-config-then-hardcoded
  -default fallback chain was correct, but it never got a `None` to fall
  through on. Found by writing an end-to-end `--config` test (above) that
  actually checked the config file's value took effect, rather than just
  checking the command still ran. Fixed by changing those fields to
  `Option<T>` with no clap default. Boolean toggle flags (`pqc_only`,
  `insecure`, `cbom`) have the same root cause but are *not* fixed here --
  making them `Option<bool>` would change their CLI syntax from a bare
  `--cbom` flag to `--cbom <true|false>`, a real UX change rather than a
  bugfix; documented as a known limitation in `smp-pqc-cli/src/config.rs`
  instead.

## [0.2.0] - 2026-07-31

### Added

- **crates.io publishing preparation**: `smp-pqc-core`, `smp-pqc-cli`,
  `smp-pqc-network`, and `smp-pqc-inventory` now have full crates.io
  metadata (`readme`, `keywords`, `categories`, a bundled `LICENSE` copy
  each) and a per-crate `README.md`. `.github/workflows/publish.yml`
  publishes all four automatically on a `vX.Y.Z` tag push, in dependency
  order, once a `CARGO_REGISTRY_TOKEN` repository secret is added -- see
  `RELEASING.md`. A `package-check` CI job runs `cargo package` for the
  three independent crates on every push to catch metadata/packaging
  regressions before they'd ever reach an actual publish attempt.
- **SSH PQC/hybrid KEX scanning** (`scan ssh`, `smp-pqc-network::ssh`): uses
  `russh` 0.62's native `mlkem768x25519-sha256` support and its
  `Handler::kex_done` callback to report the actually negotiated
  key-exchange algorithm. Manually verified against `github.com`'s real SSH
  endpoint (negotiated `curve25519-sha256`, correctly reported as non-PQC).
  Does not verify host identity (accepts any host key). No local
  test-server coverage for the positive-detection path yet, unlike
  `scan tls` -- see `docs/threat-model.md`.
- **Expanded constant-time testing** (DudeCT-based):
  - `dudect_ml_kem_512_decap.rs`: ML-KEM-512 decapsulation valid vs. corrupted ciphertext
  - `dudect_ml_kem_1024_decap.rs`: ML-KEM-1024 decapsulation valid vs. corrupted ciphertext
  - `dudect_ml_dsa_sign.rs`: ML-DSA-65 signing timing (best-effort, limited by crate's internal RNG)
  - `dudect_slh_dsa_sign.rs`: SLH-DSA-SHA2-128f signing with controlled randomizer
  - `dudect_hybrid_kem.rs`: X25519 + ML-KEM-768 hybrid combiner control-flow timing
  - All examples run with `cargo run -p smp-pqc-core --release --example <name>`
- **QUIC scanner stub** (`scan quic`, `smp-pqc-network::quic`): CLI subcommand with clear
  "not yet implemented" error; full implementation using quinn + rustls backend planned for Phase 3.
- **Inventory/CBOM classification table expansion**:
  - Added `quinn`, `quinn-proto` (QUIC protocol, PQC-capable)
  - Added `hpke` (Hybrid PKE, RFC 9180)
  - Added `tss-esapi` (TPM 2.0 TSS binding for TEE attestation)
- **Integration examples verified**: `mohawk_nexus_integration`, `smip_mwp_integration` compile and run.

### Changed

- Updated threat model documentation (`docs/threat-model.md`) with side-channel testing caveats.
- Added `tokio` dependency to `smp-pqc-cli` for QUIC async runtime.
- Added `quinn`, `quinn-proto` dependencies to `smp-pqc-network`.

### Fixed

- All workspace tests pass (73 tests across Rust workspace + Lean 4 proofs).
- Coverage maintained at ~89% (QUIC stub at 0% expected as placeholder).
- Moved `test-vectors/acvp/` (workspace root) to `smp-pqc-core/test-vectors/`
  (inside the crate). `smp-pqc-core/tests/acvp.rs`'s `include_str!` calls
  can only resolve files within the crate's own directory tree; the old
  path worked fine in this workspace but would have failed to compile for
  anyone building `smp-pqc-core` from its published crates.io tarball,
  since `cargo package` doesn't include files from outside the crate
  directory. Caught while preparing crates for publishing, before any
  version was actually published with the bug.
- `smp-pqc-inventory`'s tests read the workspace root's `Cargo.lock` via a
  `../` path for realistic test data — same category of bug, same fix
  category: bundled a real lockfile snapshot as
  `smp-pqc-inventory/tests/fixtures/sample-workspace-cargo-lock.txt` inside
  the crate instead. Verified by running `cargo test` against the actual
  extracted `cargo package` output, not just re-reading the source.
- Added `version` to `smp-pqc-cli`'s path dependencies on
  `smp-pqc-core`/`smp-pqc-network`/`smp-pqc-inventory`: crates.io resolves
  a published crate's dependencies from the registry, not local paths, and
  refuses to publish path-only dependencies without one.

## [0.1.0] - 2026-07-30

Initial release. Every item below is real, working, and tested (`cargo test
--workspace` currently runs 70 tests across the Rust workspace, plus a
separately-verified Lean 4 proof suite) — see `README.md`'s Status section
for what's still explicitly *not* implemented, and why.

### Added

- **`smp-pqc-core`**: safe wrappers over the RustCrypto `ml-kem` (FIPS 203),
  `ml-dsa` (FIPS 204), and `slh-dsa` (FIPS 205) crates, plus an illustrative
  X25519 + ML-KEM-768 hybrid KEM. Proptest-based property tests, adversarial
  tests (wrong keys, corrupted ciphertext/signature bytes, ML-KEM implicit
  rejection), and a `basic_usage` library example.
- **`smp-pqc-core/tests/acvp.rs`**: NIST ACVP known-answer tests against
  sampled real reference vectors (`test-vectors/acvp/`) covering ML-KEM
  keygen/encapsulation/decapsulation and ML-DSA/SLH-DSA keygen/signature
  verification — validated against NIST's own ground truth, not just
  internal self-consistency.
- **`smp-pqc-core/fuzz`**: a `cargo-fuzz` target for the algorithm-name
  parsers (Linux-only; runs in CI, not on Windows).
- **`smp-pqc-cli`** (`smp-pqc` binary): `test kem`/`test sig` (correctness
  roundtrips), `scan tls` (TLS PQC/hybrid handshake scanning), `inventory`
  (cryptography inventory / CBOM generation). `bench`, `verify --formal`,
  and `tee-run --attest` exist as subcommands but exit with a specific,
  honest error rather than faking output — see below.
- **`smp-pqc-bench`**: Criterion benchmarks for keygen/encapsulate/decapsulate
  and keygen/sign/verify across every ML-KEM/ML-DSA/SLH-DSA parameter set,
  plus an X25519 classical baseline.
- **`smp-pqc-network`**: real TLS 1.3 handshake scanning via rustls 0.23's
  native ML-KEM/hybrid support (`aws-lc-rs` provider) — reports the actually
  negotiated key-exchange group, not just what was offered.
- **`smp-pqc-inventory`**: Cargo.lock scanning + crypto-crate classification
  + CycloneDX-shaped CBOM generation.
- **`smp-pqc-verify`**: a Lean 4 project with machine-checked, `sorry`-free
  proofs about `smp-pqc-core`'s control-flow logic (hybrid KEM combiner,
  signature-report aggregation) — not the cryptographic primitives
  themselves.
- CI (`.github/workflows/ci.yml`): build+test on Ubuntu and Windows,
  fmt+clippy+doc lint, a Linux-only fuzz smoke test, and a Lean
  verification job.

### Known limitations (by design, not oversight)

- SSH/QUIC scanning: not implemented. Blocked on integration work (async
  runtime, algorithm introspection), not on algorithm support — `russh`
  already implements the right hybrid KEX. See `docs/threat-model.md`.
- AF_XDP zero-copy benchmarking and TEE attestation: not implemented.
  Blocked on hardware even under WSL2 (investigated and confirmed during
  development — WSL2's virtual NIC and lack of enclave passthrough rule
  both out). See `docs/threat-model.md`.
- Side-channel/constant-time verification: not implemented. Needs dedicated
  timing-analysis tooling (e.g. dudect-style), not a unit test.
- `smp-pqc-verify` proves control-flow properties, not primitive security;
  it's hand-written Lean modeling the Rust logic, not extracted from it, so
  it can silently drift out of sync if the Rust changes without a matching
  Lean update — there's no automated check tying the two together yet.

