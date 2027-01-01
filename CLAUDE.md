# ONWAI_sctp — notes for Claude Code

Rust SCTP transport for the 5G N2 interface (AMF and O-CU), carrying NGAP from `../ONWAI_ngap`. **Read `README.md` first**: it
holds the scope, the configuration table, the API the plan commits to and the step checklist (keep it ticked).

## Rules of the repo
- **Commit after every step** of the README checklist (user request, 2026-11-25). Do not push unless asked.
- `unsafe` lives only in `crates/sctp-sys` (`#![allow(unsafe_code)]`, every block with a `// SAFETY:` comment). `onwai-sctp` and
  `onwai-sctp-ngap` are `#![forbid(unsafe_code)]`.
- No `libsctp` / `netinet/sctp.h`: constants and structs are written by hand from RFC 6458 and `/usr/include/linux/sctp.h`;
  `sctp-sys/tests/abi.rs` compares them with `tests/abi_golden.txt`, which `tools/dump_abi.sh` regenerates from the installed header with
  a C compiler (`tools/dump_abi.c`). Add a constant or struct to **three** places: `consts.rs`/`types.rs`, `tools/dump_abi.c`, `tests/abi.rs`.
- One-to-one sockets: `SCTP_ABORT`/`SCTP_EOF` in send flags give EINVAL. Graceful close = `shutdown(SHUT_WR)`, abort = `SO_LINGER` 0 + close.
- Write the code from the RFCs and the kernel header; do not copy or translate other SCTP stacks. Do not mention the names
  of other 5G core projects in code, docs or commit messages (say "other public traces" if needed).
- `onwai-sctp` is NGAP-agnostic; only `onwai-sctp-ngap` may depend on ONWAI_ngap: a git dependency pinned by `rev` over HTTPS (the repo is
  public, so CI needs no key or secret), no submodule. A local override lives in the git-ignored
  `.cargo/config.local.toml` (see the `.example`); it rewrites `Cargo.lock`, so never commit the lock produced under it. Bump the `rev` in
  `crates/onwai-sctp-ngap/Cargo.toml` (both the dependency and the dev-dependency) when ONWAI_ngap changes.
- The specs are not vendored. TS 38.412 is not in `/home/sebastian/workspace/specs/TS_spec/`: any rule taken from it is marked
  **verify** in code docs and in README.
- PPID is host order in the API; the wrapper converts (kernel treats it as an opaque network-order word).
- Tests need the kernel `sctp` module: they print a skip message and pass without it, and **fail when `CI` is set**.
- `onwai-sctp-ngap` pulls the generated `ngap-types` (~660 MB to type-check). The old dev host had 1.85 GB RAM and needed `-j2`; the current one
  (30 GB, 14 cores, since 2026-11-27) does not, but keep `-j2` in mind when working on a small machine.
- Before each commit: `cargo fmt --all --check`, `cargo clippy --workspace --all-targets --all-features -j2 -- -D warnings`, `cargo test --workspace --all-features -j2`.
- CI also runs `cargo deny check` (`deny.toml`). A new licence or git source has to be added there on purpose.
- CI (`.github/workflows/ci.yml`): `permissions: contents: read`, third-party actions pinned to a commit hash (tag in the comment; look a new one up with
  `gh api repos/<owner>/<repo>/commits/<tag> --jq .sha`), and a `cargo doc` step with `RUSTDOCFLAGS="-D warnings"` so broken doc links fail.
- Commit trailer: `Co-Authored-By: Claude Sonnet 5.5 <noreply@anthropic.com>`.
