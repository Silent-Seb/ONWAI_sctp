# ONWAI_sctp

A Rust **SCTP transport wrapper** for the 5G **N2 (NG-C) interface**, for both ends of the link: the **AMF** (accepts
associations from NG-RAN nodes) and the **O-CU** (the O-RAN CU-CP, which establishes the association and starts with NG Setup).
It carries the NGAP PDUs produced by [ONWAI_ngap](../ONWAI_ngap), but its core crate knows nothing about NGAP.

> **Status: steps 0-6 done, seven review rounds applied.** 105 tests pass on loopback (kernel SCTP, real `onwai-ngap` PDUs), both example pairs run
> end to end, and the CI workflow (fmt, clippy, tests, examples) is green on GitHub. A loopback packet capture of the example pair was checked
> on 2026-11-27 (see tutorial step 6).
> Rules that come from TS 38.412, which is not in the local spec folder, are marked **verify**.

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
├── deny.toml                                           cargo-deny: advisories, licences, crate sources
├── .cargo/config.toml                                  optional local override of the ONWAI_ngap dependency
├── .cargo/config.local.toml.example                    [patch] to a sibling ../ONWAI_ngap (copy to config.local.toml; git-ignored)
├── README.md  CLAUDE.md  LICENSE  NOTICE.md
├── .github/workflows/ci.yml                            fmt, clippy -D warnings, tests (loads the sctp module on the runner), cargo deny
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
11. **Close with `shutdown().await`.** Dropping an association is graceful only if no received data is still unread; otherwise the kernel
    sends an ABORT and the peer sees `CommLost` instead of `Shutdown` (measured, pinned by a test). `shutdown()` is graceful whatever is queued.

---

## Requirements

- Linux with the SCTP kernel module: `sudo modprobe sctp` (Ubuntu may need `sudo apt install linux-modules-extra-$(uname -r)`).
  Creating an SCTP socket needs no root.
- Rust 1.100.0 (pinned by `rust-toolchain.toml`).
- For `onwai-sctp-ngap`: network access to the public ONWAI_ngap repository on GitHub: Cargo fetches the pinned revision over HTTPS, no key
  needed. To build against a sibling checkout instead, copy
  `.cargo/config.local.toml.example` to `.cargo/config.local.toml` (git-ignored; it patches `../ONWAI_ngap/crates/*`); Cargo then rewrites
  `Cargo.lock`, which must not be committed.
- Low-memory hosts: build with `-j2`; only the NGAP adapter pulls the generated `ngap-types` (about 660 MB peak to type-check).

---

## Configuration reference

What the network function (NF) can set. Two layers: `SctpConfig` (transport, shared) inside `NgapConfig` (role + NGAP). All
config structs are `#[non_exhaustive]`, are created through builders with defaults, are checked by `build()`, and derive
`serde::Deserialize` behind the optional `serde` feature (durations in milliseconds), so the NF can embed them in its own
YAML/TOML. **This repo reads no config file; loading is the NF's job.** Anything left unset stays at the kernel default. In an
`NgapConfig` file the defaults follow `role`: an AMF without `local` listens on `[::]:38412`, an O-CU without `[sctp]` has no local address.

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

**Detecting a dead peer.** The kernel defaults are tuned for the internet, not for a signalling link: heartbeats run only on idle paths
(every 30 s), and an established association is declared lost after `path_max_retrans` (5) and `assoc_max_retrans` (10) retransmission
timeouts, each one twice as long as the one before up to `rto.max` (60 s). A silent AMF can therefore stay "up" for minutes, while the NF
sends NG Setup or UE messages into the void. Choose values from the failure-detection time you need; the retransmission timeouts add up
as a doubling series, so with `rto.min` 200 ms, `rto.max` 2 s, `path_max_retrans` 3 and `assoc_max_retrans` 4 the last timeout fires about
`0.2 + 0.4 + 0.8 + 1.6 + 2 = 5 s` after the last answer (a calculation, not a measurement: check it in your own network):

```rust
let cfg = SctpConfig::builder()
    .rto(Rto::default().initial(Duration::from_millis(500)).min(Duration::from_millis(200)).max(Duration::from_secs(2)))
    .path_max_retrans(3)
    .assoc_max_retrans(4)
    .heartbeat(Duration::from_secs(5))
    .build()?;
```

Shorter limits detect failures sooner and also treat a short outage as a loss (the supervised client then reconnects and reports a new
`Up { generation }`), so pick them with the redundancy of your transport network in mind. `assoc.applied_options()` shows what the kernel
holds.

Changeable at run time (38.413 §8.7.2 / §8.7.3 TNL association changes): `ManagedClient::update_peers`, `close`,
`NgapAssociation::shutdown` / `abort`, `NgapServer::set_allow_list`, `close_association`. Everything else is fixed at start.
Adding a second TNL association means the NF starts another `ManagedClient`; `TnlaInfo { usage, weight }` is plain metadata the
NF keeps next to it (`TnlaUsage::{Ue, NonUe, Both}`, weight 0..255), with no logic in this repo.

### Who calls what

The NF owns the application logic; the wrapper owns the socket. The NF never touches `libc` or file descriptors.

| Role | NF calls | Wrapper does | NF must then |
|---|---|---|---|
| AMF | `NgapServer::bind(cfg)`, `accept()` in a loop | listens, applies allow-list and `max_associations`, hands over an `NgapAssociation` (peer addresses, assoc id, negotiated streams) | spawn a task per gNB: `recv_pdu()` → handle (incl. NG Setup) → `send_pdu()` |
| CU-CP | `ManagedClient::spawn(cfg)` (or one-shot `NgapClient::connect`) | connects, then loops *Connecting → Up → Lost → backoff*, emitting `Up { generation }` / `Down`; the back-off starts over only after an association stayed up 5 s, so an AMF that keeps refusing the O-CU is retried ever more slowly (and `GaveUp` once `max_attempts` is used up) | **send NG Setup Request on every `Up`** (38.413 §8.7.1.1), then UE-associated traffic |
| Both | `recv_pdu()` / `send_pdu(pdu, stream)` | encodes / decodes with `onwai-ngap`, picks the stream, reports `Invalid` / `AssociationLost` | apply the clause-10 reaction on `Invalid`; drop per-gNB state on `AssociationLost` |

---

## Tutorial

The listings in sections 1, 3 and 4 are the files under `examples/`, which CI builds and runs; section 2 is a snippet. Start with `sudo modprobe sctp` if the kernel
module is not loaded.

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

The network function calls `NgapServer` (AMF) or `ManagedClient` (CU-CP); the wrapper owns the socket, the streams and the reconnect.
The wrapper never sends NGAP on its own: NG Setup, the clause-10 reply to a faulty PDU and the per-gNB state are the NF's.

### 1. Echo over SCTP (core crate, no NGAP)

`crates/onwai-sctp/examples/echo_server.rs` (`cargo run -p onwai-sctp --example echo_server`):

```rust
//! Echo every SCTP message back on the stream it came in on, and print the notifications.
//!
//! `cargo run -p onwai-sctp --example echo_server [listen-addr]`   (default 127.0.0.1:38412)
//! Needs the kernel `sctp` module (`sudo modprobe sctp`).

use onwai_sctp::{Event, InitParams, OutMessage, SctpConfig, SctpListener};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let addr = std::env::args()
        .nth(1)
        .unwrap_or_else(|| "127.0.0.1:38412".into());
    let cfg = SctpConfig::builder()
        .local([addr.parse()?])
        .init(InitParams::default().streams(8, 8))
        .build()?;
    let listener = SctpListener::bind(&cfg)?;
    println!("listening on {:?}", listener.local_addrs()?);

    loop {
        let (assoc, peer) = listener.accept().await?;
        println!(
            "association {} from {:?}, {} streams",
            peer.assoc_id, peer.addrs, peer.out_streams
        );
        tokio::spawn(async move {
            loop {
                match assoc.recv().await {
                    Ok(Event::Message(m)) => {
                        println!(
                            "stream {} ppid {}: {} bytes",
                            m.stream,
                            m.ppid,
                            m.data.len()
                        );
                        if let Err(e) = assoc.send(&OutMessage::new(m.stream, m.ppid, m.data)).await
                        {
                            println!("send failed: {e}");
                            break;
                        }
                    }
                    Ok(Event::Notification(n)) => println!("notification: {n:?}"),
                    Ok(_) => {}
                    Err(e) => {
                        println!("association over: {e}");
                        break;
                    }
                }
            }
        });
    }
}
```

`crates/onwai-sctp/examples/echo_client.rs` (`cargo run -p onwai-sctp --example echo_client`):

```rust
//! Send one message and print the echo, then shut the association down gracefully.
//!
//! `cargo run -p onwai-sctp --example echo_client [server-addr ...]`   (default 127.0.0.1:38412; several addresses of one
//! multi-homed server may be given).

use onwai_sctp::{Event, OutMessage, SctpAssociation, SctpConfig};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut peers: Vec<std::net::SocketAddr> = std::env::args()
        .skip(1)
        .map(|a| a.parse())
        .collect::<Result<_, _>>()?;
    if peers.is_empty() {
        peers.push("127.0.0.1:38412".parse()?);
    }
    let assoc = SctpAssociation::connect(&SctpConfig::default(), &peers).await?;
    println!(
        "up: peer addresses {:?}, {} outbound streams",
        assoc.peer_addrs()?,
        assoc.out_streams()
    );

    assoc
        .send(&OutMessage::new(1, 60, b"hello".to_vec()))
        .await?;
    loop {
        match assoc.recv().await? {
            Event::Message(m) => {
                println!(
                    "echo on stream {}: {:?}",
                    m.stream,
                    String::from_utf8_lossy(&m.data)
                );
                break;
            }
            Event::Notification(n) => println!("notification: {n:?}"),
            _ => {}
        }
    }
    assoc.shutdown().await?;
    println!("closed gracefully");
    Ok(())
}
```

Things to notice: `accept()` returns an owned `SctpAssociation` (put it in an `Arc` to share it between a reader task and writers);
`recv()` yields `Event::Message` *or* `Event::Notification` (the `CommUp` shows up first); the PPID is a plain `60`, not a byte-swapped word;
`shutdown()` is graceful and the server sees `Shutdown`, then `ShutdownComplete`, then the association is closed.

### 2. Multi-homing

Both ends can use several addresses of one host; this is how an AMF or a CU-CP survives the loss of one path
(tested in `crates/onwai-sctp/tests/assoc.rs::multi_homing_listener_and_client`):

```rust
use std::time::Duration;
use onwai_sctp::{Event, Notification, SctpAssociation, SctpConfig, SctpListener};

// server: one port, two addresses (an ephemeral port chosen for the first one is reused for the second)
let server_cfg = SctpConfig::builder()
    .local(["10.0.0.1:38412".parse()?, "10.0.1.1:38412".parse()?])
    .heartbeat(Duration::from_secs(5)) // probe idle paths every 5 s
    .path_max_retrans(3)               // declare a path unreachable after 3 retransmissions
    .build()?;
let listener = SctpListener::bind(&server_cfg)?;

// client: both addresses of the server go into one `connectx`
let assoc = SctpAssociation::connect(&SctpConfig::default(), &["10.0.0.1:38412".parse()?, "10.0.1.1:38412".parse()?]).await?;
println!("{:?} primary {:?}", assoc.peer_addrs()?, assoc.primary_peer()?);

// a failing path is not a failure of the association: it is reported
if let Event::Notification(Notification::PeerAddrChange(change)) = assoc.recv().await? {
    println!("{} is now {:?}", change.addr, change.state);
}
```

### 3. The AMF: accept NG-RAN nodes

`crates/onwai-sctp-ngap/examples/amf_server.rs` (`cargo run -p onwai-sctp-ngap --example amf_server`):

```rust
//! The AMF side of N2: accept NG-RAN nodes and answer NG Setup Request with NG Setup Response.
//!
//! `cargo run -p onwai-sctp-ngap --example amf_server [listen-addr] [--once]`   (default 127.0.0.1:38412; `--once` serves
//! one NG Setup and exits). Pair it with the `ocu_client` example. Needs the kernel `sctp` module.

use ngap_aper::BitString;
use onwai_sctp_ngap::ngap::types::*;
use onwai_sctp_ngap::{NgapAssociation, NgapConfig, NgapEvent, NgapServer, StreamSelect};

fn ng_setup_response() -> NgapPdu {
    let plmn = PlmnIdentity(vec![0x00, 0xf1, 0x10]);
    let slices = SliceSupportList(vec![SliceSupportItem::new(SNssai::new(Sst(vec![1])))]);
    let guami = Guami::new(
        plmn.clone(),
        AmfRegionId(BitString::new(vec![1], 8).unwrap()),
        AmfSetId(BitString::new(vec![0, 0x40], 10).unwrap()),
        AmfPointer(BitString::new(vec![4], 6).unwrap()),
    );
    NgapPdu::SuccessfulOutcome(SuccessfulOutcome::NgSetupResponse(NgSetupResponse::new(
        AmfName("amf-1".into()),
        ServedGuamiList(vec![ServedGuamiItem::new(guami)]),
        RelativeAmfCapacity(255),
        PlmnSupportList(vec![PlmnSupportItem::new(plmn, slices)]),
    )))
}

/// One NG-RAN node. Returns after answering an NG Setup Request when `once` is set.
async fn serve(gnb: NgapAssociation, once: bool) {
    loop {
        match gnb.recv_pdu().await {
            Ok(NgapEvent::Pdu { decoded, stream }) => {
                println!("{} on stream {stream}", decoded.pdu.message_name());
                if let NgapPdu::InitiatingMessage(InitiatingMessage::NgSetupRequest(req)) =
                    decoded.pdu
                {
                    println!(
                        "  NG Setup Request from {:?}",
                        req.ran_node_name.map(|n| n.0)
                    );
                    // non-UE-associated signalling: stream 0
                    if let Err(e) = gnb
                        .send_pdu(&ng_setup_response(), StreamSelect::NonUe)
                        .await
                    {
                        println!("  cannot answer: {e}");
                        return;
                    }
                    println!("  NG Setup Response sent");
                    if once {
                        return;
                    }
                }
            }
            Ok(NgapEvent::Invalid { error, stream, raw }) => {
                // the codec says what clause 10 requires; sending it is the application's decision
                println!(
                    "invalid PDU ({} bytes, stream {stream}): {error} -> {:?}",
                    raw.len(),
                    error.reaction()
                );
            }
            Ok(NgapEvent::AssociationLost(cause)) => {
                println!("association lost: {cause:?}");
                return;
            }
            Ok(other) => println!("{other:?}"),
            Err(e) => {
                println!("receive failed: {e}");
                return;
            }
        }
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let once = args.iter().any(|a| a == "--once");
    let addr = args
        .iter()
        .find(|a| !a.starts_with("--"))
        .map_or("127.0.0.1:38412", String::as_str);

    let server = NgapServer::bind(NgapConfig::amf().local([addr.parse()?]))?;
    println!("AMF listening on {:?}", server.local_addrs()?);
    loop {
        let gnb = server.accept().await?;
        println!(
            "NG-RAN node connected from {:?} ({} streams)",
            gnb.peer().addrs,
            gnb.peer().out_streams
        );
        if once {
            serve(gnb, true).await;
            return Ok(());
        }
        tokio::spawn(serve(gnb, false));
    }
}
```

Admission is configured, not coded: `NgapConfig::amf().peer_allow_list(["10.0.0.0/8".parse()?]).max_associations(64)` makes `accept()`
abort peers outside the list or beyond the limit before your code sees them.

### 4. The O-CU: connect, set up, reconnect

`crates/onwai-sctp-ngap/examples/ocu_client.rs` (`cargo run -p onwai-sctp-ngap --example ocu_client`; start it before or after the AMF):

```rust
//! The O-CU (CU-CP) side of N2: connect to the AMF, send NG Setup Request on every `Up`, print what comes back.
//!
//! `cargo run -p onwai-sctp-ngap --example ocu_client [amf-addr ...]`   (default 127.0.0.1:38412). Start `amf_server`
//! first or later: the client keeps trying. Exits 0 after the NG Setup Response, 1 after 15 s without one.

use std::time::Duration;

use ngap_aper::BitString;
use onwai_sctp::Backoff;
use onwai_sctp_ngap::ngap::types::*;
use onwai_sctp_ngap::{ClientEvent, ManagedClient, NgapConfig, StreamSelect};

fn ng_setup_request() -> NgapPdu {
    let plmn = PlmnIdentity(vec![0x00, 0xf1, 0x10]);
    let slices = SliceSupportList(vec![SliceSupportItem::new(SNssai::new(Sst(vec![1])))]);
    let mut request = NgSetupRequest::new(
        GlobalRanNodeId::GlobalGnbId(GlobalGnbId::new(
            plmn.clone(),
            GnbId::GnbId(BitString::new(vec![0, 0, 0x40], 22).unwrap()),
        )),
        SupportedTaList(vec![SupportedTaItem::new(
            Tac(vec![0, 0, 1]),
            BroadcastPlmnList(vec![BroadcastPlmnItem::new(plmn, slices)]),
        )]),
        PagingDrx::V128,
    );
    request.ran_node_name = Some(RanNodeName("o-cu-1".into()));
    NgapPdu::InitiatingMessage(InitiatingMessage::NgSetupRequest(request))
}

async fn run(amf: Vec<std::net::SocketAddr>) -> Result<bool, Box<dyn std::error::Error>> {
    let cfg = NgapConfig::o_cu().peers(amf).retry(Backoff::exponential(
        Duration::from_millis(100),
        Duration::from_secs(5),
    ));
    let (client, mut events) = ManagedClient::spawn(cfg)?;

    while let Some(event) = events.recv().await {
        match event {
            ClientEvent::Up { generation, peer } => {
                // NG Setup is the first procedure after the TNL association is up: do it on every Up
                println!(
                    "up (generation {generation}) to {:?}, {} streams",
                    peer.addrs, peer.out_streams
                );
                client
                    .send_pdu(&ng_setup_request(), StreamSelect::NonUe)
                    .await?;
            }
            ClientEvent::Pdu { decoded, stream } => {
                println!("{} on stream {stream}", decoded.pdu.message_name());
                if matches!(
                    decoded.pdu,
                    NgapPdu::SuccessfulOutcome(SuccessfulOutcome::NgSetupResponse(_))
                ) {
                    client.close();
                    return Ok(true);
                }
            }
            ClientEvent::ConnectFailed { attempts, error } => {
                println!("attempt {attempts} failed: {error}")
            }
            ClientEvent::Down { generation, cause } => {
                println!("down (generation {generation}): {cause:?}")
            }
            ClientEvent::Closed | ClientEvent::GaveUp { .. } => break,
            other => println!("{other:?}"),
        }
    }
    Ok(false)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut amf: Vec<std::net::SocketAddr> = std::env::args()
        .skip(1)
        .map(|a| a.parse())
        .collect::<Result<_, _>>()?;
    if amf.is_empty() {
        amf.push("127.0.0.1:38412".parse()?);
    }
    match tokio::time::timeout(Duration::from_secs(15), run(amf)).await {
        Ok(Ok(true)) => println!("NG Setup done"),
        Ok(Ok(false)) | Err(_) => {
            eprintln!("no NG Setup Response");
            std::process::exit(1);
        }
        Ok(Err(e)) => {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
    }
    Ok(())
}
```

UE-associated messages: `client.send_pdu(&pdu, StreamSelect::Ue(ran_ue_ngap_id))` keeps each UE on one stream >= 1 (`StreamPolicy`), and
`client.current().map(|a| a.forget_ue(id))` releases the pin when the UE context ends. The AMF replies on the stream a request arrived on with
`StreamSelect::Explicit(stream)`. `client.update_peers(new_addresses)` follows an AMF address change (38.413 clauses 8.7.2 / 8.7.3).

### 5. Handling faults

* `NgapEvent::Invalid { error, stream, raw }`: not a usable PDU. `error.reaction()` is what clause 10 requires (`ErrorIndication`,
  `UnsuccessfulOutcome`, `LocalErrorHandling`, `Ignore`); `error.error_indication()` builds the message for you to fill in and send with
  `send_pdu`. The adapter sends nothing itself, and the association stays up.
* `NgapEvent::AssociationLost(cause)` (AMF) / `ClientEvent::Down { cause }` (O-CU): the signalling connection broke (38.413 clause 6).
  The AMF drops its per-gNB state; the supervised client reconnects and reports `Up` with the next `generation`.
* `NgapEvent::Restarted`: the peer restarted the association and lost its state; run NG Setup again.
* `NgapEvent::ForeignPpid` / `TooLarge`: a message that is not NGAP / is above `max_message_len`; both are handed over, neither closes the association.
* Errors from `send_pdu`: `NgapError::NotConnected` (supervised client is down), `Sctp(MessageTooLarge)` (bigger than the send buffer, see below),
  `Sctp(InvalidStream)`, `Encode` (the PDU cannot be APER-encoded).

Largest message: the kernel refuses a message bigger than the socket's send buffer, and `SO_SNDBUF` is capped by `net.core.wmem_max`
(212 992 on the development host); `assoc.applied_options()?.send_buffer` shows what you got. NGAP PDUs are far smaller in practice
(the largest sample, an Initial Context Setup Request, is 8.5 KB).

### 6. Inspecting traffic

```bash
dumpcap -i lo -f sctp -w n2.pcap            # no root if you are in the `wireshark` group; or: sudo tcpdump -i lo -w n2.pcap sctp
```
Then open `n2.pcap` in Wireshark with the display filter `ngap`. Expect payload protocol identifier 60, NG Setup on stream 0,
UE-associated messages on a stream >= 1.

Checked on 2026-11-27 with the `amf_server` / `ocu_client` pair on `lo` (11 packets): INIT / INIT-ACK negotiate 8 outbound and 8 inbound
streams; the O-CU's DATA chunk (53 bytes) and the AMF's answer (47 bytes) are both **PPID 60, stream 0, SSN 0, ordered**; they begin with
`00 15` (initiatingMessage, procedure code 21, NG Setup) and `20 15` (successfulOutcome, procedure code 21); the AMF then closes with
SHUTDOWN / SHUTDOWN-ACK / SHUTDOWN-COMPLETE. The chunks were decoded with a small throw-away script, not with the Wireshark `ngap` dissector
(`tshark` was not installed), and these examples send no UE-associated message, so "stream >= 1 for UEs" is still covered only by the
`e2e` test, not by a capture.

### 7. Running the tests

```bash
sudo modprobe sctp
cargo test --workspace --all-features -j2    # 105 tests; the adapter's fetch ONWAI_ngap from GitHub over HTTPS (or use the local override)
cargo test -p sctp-sys -p onwai-sctp -j2     # no ONWAI_ngap needed
cargo deny check                            # advisories, licences, crate sources (deny.toml); also a CI job
```
Without the kernel module the kernel-backed tests print `SKIPPED` and pass; with `CI` set they fail instead. More in `docs/testing.md`.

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
      `NgapClient`, `ManagedClient` (`Up { generation }` / `Down` / `GaveUp`, `update_peers`, `close`). 28 tests at that step, 35 now (real `onwai-ngap` over real SCTP):
      NG Setup O-CU -> AMF -> O-CU; 13 sample PDUs (copied from ONWAI_ngap's `testdata`, up to 8.5 KB) decode and re-encode byte-identically after
      the transport; garbage and truncated PDUs arrive as `Invalid` with their clause-10 reaction and the association survives; one stream per UE
      (>= 1) and stream 0 for non-UE; one negotiated stream means everything on 0; foreign PPID; loss reported once (abort -> `CommLost`,
      graceful -> `PeerShutdown`); refused peers never reach `accept`; the supervised client reconnects with a new generation, follows
      `update_peers`, runs out of retries, closes.
      Findings: (a) a peer that aborts right after the handshake makes the kernel answer `EINVAL` to `SCTP_STATUS`; `SctpAssociation` now takes a
      snapshot of the peer at establishment (`peer_info()` is infallible) and treats that case as "closed" (retried by `connect_with_retry`, skipped
      by `accept`); (b) `NgapEvent::Pdu` boxes the `Decoded` (a decoded PDU is large); (c) ONWAI_ngap is a git dependency pinned by `rev` over HTTPS
      (public repository); a local override goes in the git-ignored `.cargo/config.local.toml`.
- [x] **Review fixes (2026-11-28).** (a) `ManagedClient` reset its back-off at every establishment, so an AMF that accepts and aborts (allow-list,
      `max_associations`) was retried ~11 times a second for ever; now the reset needs 5 s of uptime and a lost association with `max_attempts` used up
      ends with `GaveUp`; (b) `recv` spun on an end-of-file that came while a message was half received; (c) messages and notifications are
      reassembled in separate buffers; (d) `SctpListener::accept` waits out `EMFILE` / `ENFILE` / `ENOMEM` / `ENOBUFS` instead of failing;
      (e) a full event channel no longer delays `close()`; (f) a malformed SCTP notification is skipped by `recv_pdu` instead of ending the
      association; (g) a second review: `NgapConfig::validate` and `ManagedClient::update_peers` check the AMF address list (one family, one port;
      `update_peers` also ignores repeated addresses), so a bad runtime update is refused instead of dropping the association and ending the supervisor. 100 tests.
- [x] **Fourth review (2026-11-28).** (a) the ONWAI_ngap pin was 10 commits behind (it lacked the clause 10.3.5 tolerance for a missing
      non-Reject mandatory IE and the any-depth unknown-IE check); now `4bc7f35`; (b) the docs said dropping an association closes it gracefully: with
      unread data the kernel aborts, so the docs say so and a test pins both that and the graceful `shutdown()`; (c) docs for `StreamSelect::Explicit`
      (outbound stream count) and `RoundRobinPinned` (call `forget_ue`); the server sweeps dead registry entries only when they could outnumber live
      ones. 101 tests.
- [x] **Fifth review (2026-11-28).** (a) an `NgapConfig` file with `role = "ocu"` and no `[sctp]` table inherited the AMF's `[::]:38412` as its
      local address (IPv4 peers: `MixedFamilies`; IPv6 peers: the O-CU bound the AMF's own port); defaults are now applied per role when the
      file is read; (b) a heartbeat interval below 1 ms was accepted and sent to the kernel as 0 (= unchanged); now rejected. Probed and fine: a
      `[::]` listener serves IPv4 and IPv6 clients (an IPv4 peer shows as `[::ffff:a.b.c.d]` on the AMF side). 102 tests.
- [x] **Sixth review (2026-11-28).** (a) on a host without IPv6 the default AMF address `[::]:38412` failed with "the kernel has no SCTP support
      (modprobe sctp)"; it is now `Error::Ipv6Unavailable` and says to use IPv4 addresses; (b) `send` / `recv` met `ETIMEDOUT` (what the kernel keeps
      for an association that ran out of retransmissions) as a plain I/O error, so `is_closed()` was false for exactly the dead-peer case; it now maps
      to `Closed`. Both are unit-tested on the classification only: a host without IPv6 and a real retransmission timeout (needs root to drop
      packets; unprivileged network namespaces are off on this host) were not reproduced. 104 tests.
- [x] **Seventh review (2026-11-28).** No defect found. Checked: the README's example listings are byte-identical to the example files and the two
      other snippets compile; no other project names or TODO markers in the repo; `parse_notification` survived 5.5 million structured random inputs
      (debug build, overflow checks on); a bounded version is now `structured_garbage_never_panics`. 105 tests.
- [x] **6. Examples, docs, CI** — `echo_server` / `echo_client` (`onwai-sctp`), `amf_server` / `ocu_client` (`onwai-sctp-ngap`), run end to end on
      this host (echo with a graceful shutdown; the O-CU retries four times until the AMF starts, then NG Setup completes); `docs/architecture.md`,
      `docs/ngap-transport-rules.md`, `docs/testing.md`; the tutorial above is built from the example files; CI loads the `sctp` module, runs fmt /
      clippy / tests and both example pairs. A packet capture of the NG Setup exchange was checked afterwards (2026-11-27, tutorial step 6).

## Open items

1. **TS 38.412 is not in `specs/TS_spec/`.** PPID 60, port 38412, stream 0 for non-UE signalling and "who initiates" are written from
   memory; the list to check is in `docs/ngap-transport-rules.md`.
2. **CI has never run successfully.** The `onwai-ngap` git dependency is a public repository fetched over HTTPS, so the workflow needs no
   secret; the open question is whether the runner can `modprobe sctp` (`.github/workflows/ci.yml`).
3. **Packet capture:** the NG Setup exchange was captured and hand-decoded (PPID 60, stream 0). Still to do: open a capture in the Wireshark `ngap`
   dissector, and capture UE-associated traffic on a stream >= 1 (needs an example that sends an Initial UE Message).
4. Not implemented, by design: DTLS / SCTP-AUTH, one-to-many sockets, Windows / macOS, TNL association selection by weight.
5. Possible later work: a cargo-fuzz target for `parse_notification` (a structured-random test is in `tests/notify.rs`, and a one-off run of 5.5 million inputs found nothing), SCTP over UDP (`encaps_port`), metrics hooks, a second example with
   Initial UE Message and UE-associated stream use end to end.
6. Nothing is pushed; `origin` is set to `git@github.com:Silent-Seb/ONWAI_sctp.git`.
