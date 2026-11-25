# ONWAI_sctp

A Rust **SCTP transport wrapper** for the 5G **N2 (NG-C) interface**, for both ends of the link: the **AMF** (accepts
associations from NG-RAN nodes) and the **O-CU** (the O-RAN CU-CP, which establishes the association and starts with NG Setup).
It carries the NGAP PDUs produced by [ONWAI_ngap](../ONWAI_ngap), but its core crate knows nothing about NGAP.

> **Status: steps 0-5 done (skeleton, `sctp-sys`, config / notifications / socket options, async listener and association, reconnect, NGAP adapter); step 6 (examples, docs, CI) is open.** This README fixes the scope, the repository skeleton, the configuration
> surface and the intended API. The checklist at the end is the source of truth; the tutorial shows the **target API** and is
> corrected as each step lands. Not committed, not pushed.

**Scope:** Linux kernel SCTP (one-to-one sockets), multi-homing, multi-streaming, typed notifications, async on tokio, and an
NGAP adapter (PPID 60, port 38412, stream policy, supervised reconnect for the O-CU).
**Not in scope:** DTLS / SCTP-AUTH; IPsec (deploy it under the socket); one-to-many sockets and peel-off; non-Linux;
NGAP procedure state machines, per-UE / per-gNB state, AP-ID handling and clause-10 *replies* (those belong to the AMF and
O-CU applications); load-balancing across TNL associations.

---

## Where the rules come from

| Source | What this repo takes from it |
|---|---|
| 3GPP TS 38.413 (Rel-19 v19.4.0) | Clause 5: non-UE-associated vs UE-associated signalling. Clause 6: the signalling connection **delivers NGAP messages in sequence** and NGAP is **notified when it breaks**. §8.7.1.1: NG Setup is the first procedure after the TNL association is operational. §8.7.2 / §8.7.3: TNL association add / update / remove. §9.3.2.9–10: `TNLAssociationUsage` (`ue`, `non-ue`, `both`) and `TNLAddressWeightFactor` (0..255). |
| 3GPP TS 38.412 *(not in the local spec folder; every rule from it is marked **verify**)* | SCTP PPID 60, destination port 38412, stream 0 for non-UE-associated signalling, at least one further stream for UE-associated signalling. |
| 3GPP TS 33.501 | N2 protection (IPsec, DTLS). Outside this crate. |
| RFC 9260 / 4960, RFC 6458, `sctp(7)`, `linux/sctp.h` | The protocol, the sockets API we implement, and the kernel ABI. |

The specifications are **not vendored** and not copied here (see `NOTICE.md`). Where this README and a specification disagree,
**the specification wins**. TS 38.413 does *not* define PPID, port or stream numbers; those are in TS 38.412 — add it to the spec
folder and check the **verify** items before relying on them.

The code is written from the protocol documents and the kernel header, not translated from another SCTP stack.

---

## Repository structure

```
ONWAI_sctp/
├── Cargo.toml  rust-toolchain.toml  rustfmt.toml       workspace; toolchain pinned to 1.100.0 like ONWAI_ngap
├── .cargo/config.toml                                  git-fetch-with-cli (ONWAI_ngap is private) + optional local override
├── .cargo/config.local.toml.example                    [patch] to a sibling ../ONWAI_ngap (copy to config.local.toml; git-ignored)
├── README.md  CLAUDE.md  LICENSE  NOTICE.md
├── .github/workflows/ci.yml                            fmt, clippy -D warnings, tests (loads the sctp module on the runner)
├── docs/
│   ├── architecture.md          layering, where `unsafe` lives, cancel-safety, data flow
│   ├── ngap-transport-rules.md  what 38.413 / 38.412 require of the transport, with the "verify" list
│   └── testing.md               loopback and multi-homing setup, tcpdump / Wireshark PPID check, skip-vs-fail rules
└── crates/
    ├── sctp-sys/         hand-written   raw Linux SCTP ABI: constants, #[repr(C)] structs, syscall wrappers   (the ONLY `unsafe`)
    ├── onwai-sctp/       hand-written   safe tokio API: SctpConfig, SctpListener, SctpAssociation, Event, Notification, Backoff
    └── onwai-sctp-ngap/  hand-written   NGAP adapter over onwai-ngap: NgapServer (AMF), NgapClient / ManagedClient (O-CU), streams
```

```
sctp-sys  ←  onwai-sctp  ←  onwai-sctp-ngap  ── git / path dependency (no submodule, no copy) ──→  ONWAI_ngap
```

Planned files per crate:

| Crate | Files |
|---|---|
| `sctp-sys` | `consts.rs` `types.rs` `addr.rs` `sys.rs`, `tests/abi.rs` |
| `onwai-sctp` | `config.rs` `socket.rs` `notify.rs` `cmsg.rs` `assoc.rs` `listener.rs` `event.rs` `reconnect.rs` `error.rs`, `tests/`, `examples/` |
| `onwai-sctp-ngap` | `consts.rs` `streams.rs` `config.rs` `assoc.rs` `server.rs` `client.rs`, `tests/`, `examples/` |

`unsafe` is denied workspace-wide; only `sctp-sys` allows it, and every block carries a `// SAFETY:` comment. The other two
crates are `#![forbid(unsafe_code)]`. Only `onwai-sctp-ngap` depends on ONWAI_ngap, so the core builds without its 70k-line
generated crate.

---

## Design

1. **One-to-one sockets (`SOCK_STREAM`), one fd per association.** `accept()` yields an association, each with its own task,
   back-pressure and close.
2. **Multi-homing is first class.** `bindx` for several local addresses, `connectx` for several peer addresses,
   `local_addrs()` / `peer_addrs()` / `primary_peer()`, heartbeat and path-retransmission limits, peer-address-change events.
3. **Host-order PPID in the API.** The kernel carries the PPID as an opaque network-order word; the wrapper converts, so you
   pass and read `60`. A test pins the wire value against a raw `sendmsg` on the other side.
4. **No C library.** The host needs the kernel SCTP module but not `libsctp-dev`; constants and structs come from the kernel
   header (`linux/sctp.h`) and are checked against it by a test.
5. **Ancillary-data API only** (RFC 6458: `SCTP_SNDINFO` on send, `SCTP_RCVINFO` on receive, `SCTP_EVENT` for notifications).
6. **Reassembly inside the wrapper, cancel-safe.** A message the kernel delivers in pieces is rebuilt in the association's own
   state, so dropping a `recv()` future loses nothing. A message larger than `max_message_len` is drained and reported as an
   error without losing stream synchronisation.
7. **Notifications are typed events**, not hidden: `CommUp`, `CommLost`, `Restart`, `ShutdownComplete`, `PeerAddrChange`,
   `SendFailed`, `RemoteError`, …
8. **`&self` I/O.** `Arc<SctpAssociation>` is shared by one reader task and any number of writers.
9. **The adapter sends nothing on its own.** Like the codec, it hands you what happened (`Invalid`, `AssociationLost`,
   `Up { generation }`) and you decide what to send (NG Setup, Error Indication, …).
10. **NGAP is always sent ordered** (38.413 clause 6, in-sequence delivery); unordered delivery is not offered by the adapter.

---

## Requirements

- Linux with the SCTP kernel module: `sudo modprobe sctp` (Ubuntu may need `sudo apt install linux-modules-extra-$(uname -r)`).
  Creating an SCTP socket needs no root.
- Rust 1.100.0 (pinned by `rust-toolchain.toml`).
- For `onwai-sctp-ngap`: SSH access to the (private) ONWAI_ngap repository: Cargo fetches the pinned revision with the `git` command
  (`net.git-fetch-with-cli` in `.cargo/config.toml`). To build against a sibling checkout instead, copy
  `.cargo/config.local.toml.example` to `.cargo/config.local.toml` (git-ignored; it patches `../ONWAI_ngap/crates/*`); Cargo then rewrites
  `Cargo.lock`, which must not be committed.
- Low-memory hosts: build with `-j2`; only the NGAP adapter pulls the generated `ngap-types` (about 660 MB peak to type-check).

---

## Configuration reference

What the network function (NF) can set. Two layers: `SctpConfig` (transport, shared) inside `NgapConfig` (role + NGAP). All
config structs are `#[non_exhaustive]`, are created through builders with defaults, are checked by `build()`, and derive
`serde::Deserialize` behind the optional `serde` feature (durations in milliseconds), so the NF can embed them in its own
YAML/TOML. **This repo reads no config file; loading is the NF's job.** Anything left unset stays at the kernel default.

| Parameter | Default | AMF | CU-CP | Maps to |
|---|---|:-:|:-:|---|
| `local` addresses (multi-homed), `port` | AMF `[::]:38412`; CU none (ephemeral) | listen | optional source | `bindx` |
| `peers` (AMF addresses: one association, multi-homed) | — | — | required | `connectx` |
| `backlog` | 128 | ✔ | — | `listen` |
| `max_associations` (extra peers are aborted) | unlimited | ✔ | — | wrapper |
| `peer_allow_list` (IP / CIDR; others aborted before the NF sees them) | allow all | ✔ | — | wrapper |
| `init.out_streams`, `init.max_in_streams` | 16 / 16 | ✔ | ✔ | `SCTP_INITMSG` |
| `init.max_attempts`, `init.max_init_timeo` | kernel | ✔ | ✔ | `SCTP_INITMSG` |
| `rto.initial` / `min` / `max` | kernel | ✔ | ✔ | `SCTP_RTOINFO` |
| `assoc_max_retrans`, `path_max_retrans` | kernel | ✔ | ✔ | `SCTP_ASSOCINFO`, `SCTP_PEER_ADDR_PARAMS` |
| `heartbeat` interval / disable | 30 s | ✔ | ✔ | `SCTP_PEER_ADDR_PARAMS` |
| `sack_delay`, `sack_freq` | kernel | ✔ | ✔ | `SCTP_DELAYED_SACK` |
| `nodelay` | true | ✔ | ✔ | `SCTP_NODELAY` |
| `send_buffer`, `recv_buffer` | kernel | ✔ | ✔ | `SO_SNDBUF`, `SO_RCVBUF` |
| `max_message_len` | 256 KiB | ✔ | ✔ | wrapper (reassembly cap) |
| `dscp` | none | ✔ | ✔ | `IP_TOS` / `IPV6_TCLASS` |
| `ipv6_only`, `reuse_addr`, `bind_device` | off / on / none | ✔ | ✔ | socket options |
| `connect_timeout`, `shutdown_timeout` | 5 s / 3 s | — | ✔ | wrapper |
| `retry` (`Backoff`: initial, max, jitter, max attempts) | 100 ms → 10 s, endless | — | ✔ | wrapper |
| `stream_policy`, `streams` | `PerUeHash`, 8 | ✔ | ✔ | adapter |

Changeable at run time (38.413 §8.7.2 / §8.7.3 TNL association changes): `ManagedClient::update_peers`, `close`,
`NgapAssociation::shutdown` / `abort`, `NgapServer::set_allow_list`, `close_association`. Everything else is fixed at start.
Adding a second TNL association means the NF starts another `ManagedClient`; `TnlaInfo { usage, weight }` is plain metadata the
NF keeps next to it (`TnlaUsage::{Ue, NonUe, Both}`, weight 0..255), with no logic in this repo.

### Who calls what

The NF owns the application logic; the wrapper owns the socket. The NF never touches `libc` or file descriptors.

| Role | NF calls | Wrapper does | NF must then |
|---|---|---|---|
| AMF | `NgapServer::bind(cfg)`, `accept()` in a loop | listens, applies allow-list and `max_associations`, hands over an `NgapAssociation` (peer addresses, assoc id, negotiated streams) | spawn a task per gNB: `recv_pdu()` → handle (incl. NG Setup) → `send_pdu()` |
| CU-CP | `ManagedClient::spawn(cfg)` (or one-shot `NgapClient::connect`) | connects, then loops *Connecting → Up → Lost → backoff*, emitting `Up { generation }` / `Down` | **send NG Setup Request on every `Up`** (38.413 §8.7.1.1), then UE-associated traffic |
| Both | `recv_pdu()` / `send_pdu(pdu, stream)` | encodes / decodes with `onwai-ngap`, picks the stream, reports `Invalid` / `AssociationLost` | apply the clause-10 reaction on `Invalid`; drop per-gNB state on `AssociationLost` |

---

## Tutorial (target API)

> These listings show the API the plan commits to. They are moved into `examples/` (compiled in CI) as each step is done, and
> this section is then regenerated from those files.

### 0. Lifecycle in one picture

```
 O-CU (CU-CP)                                        AMF
 ManagedClient::spawn ── connectx / INIT ─────────▶  NgapServer::accept
        Up{generation=1} ◀──── CommUp ────────────▶  NgapAssociation
 send NG Setup Request ── stream 0, PPID 60 ──────▶  recv_pdu → NG Setup Request
        recv_pdu ◀───────── stream 0 ─────────────  send_pdu(NG Setup Response)
 UE traffic ── stream ≥ 1 (pinned per UE) ─────────▶  recv_pdu …
        Down{cause} ◀──── link lost ───────────────  AssociationLost
        Up{generation=2} (after backoff)  → send NG Setup Request again
```

### 1. Echo over SCTP (core crate, no NGAP)

```rust
use onwai_sctp::{Event, OutMessage, SctpAssociation, SctpConfig, SctpListener};

// server
let cfg = SctpConfig::builder().local(["127.0.0.1:38412".parse()?]).build()?;
let listener = SctpListener::bind(&cfg)?;
let (assoc, _peer) = listener.accept().await?;                 // SctpAssociation (Arc it to share)
while let Event::Message(m) = assoc.recv().await? {
    assoc.send(&OutMessage::new(m.stream, m.ppid, m.data)).await?;   // echo on the same stream
}

// client
let cfg = SctpConfig::builder().build()?;
let assoc = SctpAssociation::connect(&cfg, &["127.0.0.1:38412".parse()?]).await?;
assoc.send(&OutMessage::new(0, 60, b"hello".as_slice())).await?;
match assoc.recv().await? {
    Event::Message(m) => println!("stream {} ppid {} {:?}", m.stream, m.ppid, m.data),
    Event::Notification(n) => println!("{n:?}"),                // CommUp, PeerAddrChange, …
}
```

### 2. Multi-homing

```rust
let cfg = SctpConfig::builder()
    .local(["10.0.0.1:38412".parse()?, "10.0.1.1:38412".parse()?])   // AMF, two paths
    .heartbeat(Duration::from_secs(5)).path_max_retrans(3)
    .build()?;
let assoc = SctpAssociation::connect(&client_cfg, &["10.0.0.1:38412".parse()?, "10.0.1.1:38412".parse()?]).await?;
println!("{:?} primary {:?}", assoc.peer_addrs()?, assoc.primary_peer()?);
// a failing path shows up as Event::Notification(Notification::PeerAddrChange { .. })
```

### 3. AMF side

```rust
use onwai_sctp_ngap::{NgapConfig, NgapEvent, NgapServer, StreamSelect};
use onwai_ngap::types::*;

let mut server = NgapServer::bind(NgapConfig::amf().local(["[::]:38412".parse()?]).streams(8))?;
loop {
    let gnb = server.accept().await?;                          // NgapAssociation
    tokio::spawn(async move {
        while let Ok(ev) = gnb.recv_pdu().await {
            match ev {
                NgapEvent::Pdu { decoded, .. } => { /* NG Setup Request → build NgSetupResponse */
                    gnb.send_pdu(&response, StreamSelect::NonUe).await.ok(); }
                NgapEvent::Invalid { error, .. } => { /* error.reaction(), error.error_indication() */ }
                NgapEvent::AssociationLost(_) => break,        // drop per-gNB state
            }
        }
    });
}
```

### 4. O-CU side

```rust
use onwai_sctp::Backoff;
use onwai_sctp_ngap::{ClientEvent, ManagedClient, NgapConfig, StreamSelect};

let (client, mut events) = ManagedClient::spawn(
    NgapConfig::o_cu().peers(["10.0.0.1:38412".parse()?, "10.0.1.1:38412".parse()?])
        .retry(Backoff::exponential(Duration::from_millis(100), Duration::from_secs(10))))?;
while let Some(ev) = events.recv().await {
    match ev {
        ClientEvent::Up { generation, .. } => client.send_pdu(&ng_setup_request, StreamSelect::NonUe).await?,
        ClientEvent::Pdu { decoded, .. }   => { /* NG Setup Response, DL NAS Transport, … */ }
        ClientEvent::Down { cause }        => eprintln!("N2 down: {cause}"),   // reconnect is automatic
        ClientEvent::Invalid { error, .. } => { /* clause-10 reaction */ }
    }
}
// UE-associated traffic keeps one stream per UE (stream >= 1):
client.send_pdu(&initial_ue_message, StreamSelect::Ue(ran_ue_ngap_id)).await?;
```

### 5. Handling faults

`NgapEvent::Invalid` carries the `onwai_ngap::DecodeError` and the raw octets; `error.reaction()` tells you whether to answer
with an Error Indication, the procedure's failure message, or nothing. The adapter never answers by itself. A broken
association arrives as `AssociationLost` (AMF) or `Down` (CU-CP); the AMF drops the gNB's state, the CU-CP supervisor reconnects
and announces the new `generation`.

### 6. Inspecting traffic

```bash
sudo tcpdump -i lo -w n2.pcap sctp          # then open in Wireshark, filter: ngap
```
Expect payload protocol identifier 60, NG Setup on stream 0, UE-associated messages on a stream ≥ 1.

### 7. Running the tests

```bash
cargo test -p sctp-sys -p onwai-sctp -j2     # needs the kernel sctp module, no ONWAI_ngap
cargo test -p onwai-sctp-ngap -j2            # fetches ONWAI_ngap (git, SSH) or uses the local override
```
Without the kernel module the tests print a skip message and pass; when `CI` is set they fail instead.

---

## Implementation steps

- [x] **0. Bootstrap** — workspace, toolchain pin, lints, LICENSE / NOTICE, `.gitignore`, `.cargo/config.toml`, CLAUDE.md, CI skeleton.
- [x] **1. `sctp-sys`** — constants, `repr(C)` structs, address packing, `socket` / `bindx` / `connectx` / `sendmsg` / `recvmsg` /
      `getsockopt` / `setsockopt` / `getpaddrs` / `getladdrs`. Verified: `tests/abi.rs` compares 90 constants and 19 structure sizes / 110 field offsets with a table produced from the real
      `linux/sctp.h` (`tools/dump_abi.sh`, needs a C compiler only to regenerate); `tests/kernel.rs` round-trips the option structures through the
      kernel and runs a multi-homed association (streams, PPID, partial delivery, notifications, shutdown, abort).
      Finding: on one-to-one sockets the kernel rejects `SCTP_ABORT` / `SCTP_EOF` in the send flags (`EINVAL`), so the wrapper will close
      gracefully with `shutdown(SHUT_WR)` and abort with `SO_LINGER` 0 + close (no abort cause can be sent that way).
- [x] **2. `onwai-sctp` pure parts** — config + builder + validation + `serde`, notification parser, ancillary-data build / parse, errors.
      Verified (20 tests): defaults pinned; 25 invalid values rejected; TOML / JSON round trip with `--features serde`; notifications parsed from
      hand-built buffers, every truncation an error, 25,000 garbage inputs never panic; **every config row read back from the kernel**
      (`SctpSocket::applied`). Finding: `SCTP_FRAGMENT_INTERLEAVE` is a plain `int` on Linux, not `sctp_assoc_value`. A failing option is
      reported by name (`Error::SocketOption`). `cmsg.rs` from the plan was not needed: `sctp-sys` already builds `SCTP_SNDINFO` and parses `SCTP_RCVINFO`.
- [x] **3. `onwai-sctp` async I/O** — listener, association, reassembly, size cap, events. Verified by 17 loopback tests (+ 6 unit tests of the reassembler): PPID
      byte order against a raw `sctp-sys` peer in both directions, per-stream ordering, a message as large as the send buffer, over-cap message
      discarded without losing sync, `COMM_UP` / `SHUTDOWN` / `COMM_LOST` notifications, multi-homed listener and `connectx`, 50 associations on
      one listener, option inheritance by accepted associations, closed-port connect fails fast, **cancel-safe `recv`** (reader cancelled
      hundreds of times mid-message, data intact), back-pressure (`send` waits when the peer does not read).
      Findings: (a) tokio's `AsyncFd::register` is `unsafe`, so registration lives in `sctp_sys::reactor` and `onwai-sctp` stays `forbid(unsafe_code)`;
      (b) SCTP refuses a message larger than `SO_SNDBUF`, which is itself capped by `net.core.wmem_max` (212 992 here), so the largest message is
      what `applied_options().send_buffer` reports (`Error::MessageTooLarge` carries it); (c) a "dead first address" cannot be simulated on
      loopback (a closed port answers ABORT), so `connectx` multi-address behaviour is tested only with a multi-homed listener;
      (d) `accept` returns an owned `SctpAssociation` (wrap it in `Arc` to share) and `abort(self)` consumes it, because a one-to-one socket can only
      send an ABORT by being closed; `shutdown(&self)` is graceful (`SHUT_WR`) and polls the association state until closed or `shutdown_timeout`.
- [x] **4. Reconnect helper** — `Backoff` (exponential, factor, downward jitter so a delay never exceeds `max`, seedable, `max_attempts`, serde),
      `BackoffState` (what the supervised client will walk) and `connect_with_retry` (configuration errors are never retried; `Error::RetriesExhausted`
      keeps the last error). 8 tests: exact schedules, jitter bounds and reproducibility, a listener that appears 400 ms late is reached, and the
      elapsed time of an exhausted run matches the schedule. Not done with tokio's paused clock: with real socket I/O pending it auto-advances
      and fires `connect_timeout` spuriously, so the schedule is checked as pure data plus real (short) delays.
- [x] **5. `onwai-sctp-ngap`** — constants, `StreamPolicy` / `UeStreamMap`, `NgapConfig` (serde, `Cidr` allow-list), `NgapAssociation`
      (`send_pdu` / `send_raw` / `recv_pdu`, `NgapEvent`, `TnlaInfo`), `NgapServer` (allow-list, `max_associations`, registry, `close_association`),
      `NgapClient`, `ManagedClient` (`Up { generation }` / `Down` / `GaveUp`, `update_peers`, `close`). 28 tests (real `onwai-ngap` over real SCTP):
      NG Setup O-CU -> AMF -> O-CU; 13 sample PDUs (copied from ONWAI_ngap's `testdata`, up to 8.5 KB) decode and re-encode byte-identically after
      the transport; garbage and truncated PDUs arrive as `Invalid` with their clause-10 reaction and the association survives; one stream per UE
      (>= 1) and stream 0 for non-UE; one negotiated stream means everything on 0; foreign PPID; loss reported once (abort -> `CommLost`,
      graceful -> `PeerShutdown`); refused peers never reach `accept`; the supervised client reconnects with a new generation, follows
      `update_peers`, runs out of retries, closes.
      Findings: (a) a peer that aborts right after the handshake makes the kernel answer `EINVAL` to `SCTP_STATUS`; `SctpAssociation` now takes a
      snapshot of the peer at establishment (`peer_info()` is infallible) and treats that case as "closed" (retried by `connect_with_retry`, skipped
      by `accept`); (b) `NgapEvent::Pdu` boxes the `Decoded` (a decoded PDU is large); (c) ONWAI_ngap is a git dependency pinned by `rev` over SSH
      (private repository); a local override goes in the git-ignored `.cargo/config.local.toml`.
- [ ] **6. Examples, docs, CI** — `echo_*`, `amf_server`, `ocu_client`; `docs/*`; CI that loads the `sctp` module.

## Open items

1. **TS 38.412 is not in `specs/TS_spec/`.** PPID 60, port 38412 and the stream rules are written from memory; verify them.
2. The `onwai-ngap` git dependency needs repository access in CI (the repo may be private).
3. Nothing is committed or pushed yet.
