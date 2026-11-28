# Architecture

## Layers

```
 network function (AMF or O-CU application)
        │  NgapServer / NgapClient / ManagedClient          decode_pdu / encode_pdu (ONWAI_ngap)
 ┌──────▼─────────────────────────────────────────────────────────────────────┐
 │ onwai-sctp-ngap   PPID 60, port 38412, stream policy, admission, supervision │
 ├────────────────────────────────────────────────────────────────────────────┤
 │ onwai-sctp        config, listener, association, reassembly, notifications, │
 │                   back-off     (tokio AsyncFd; forbid(unsafe_code))         │
 ├────────────────────────────────────────────────────────────────────────────┤
 │ sctp-sys          constants, repr(C) structs, syscalls, reactor registration │
 │                   (the only `unsafe`; no libsctp)                            │
 └──────▲─────────────────────────────────────────────────────────────────────┘
        │  socket(AF_INET[6], SOCK_STREAM, IPPROTO_SCTP), sendmsg/recvmsg + cmsg, setsockopt(SOL_SCTP, ...)
     Linux kernel SCTP
```

`onwai-sctp` knows nothing about NGAP. `onwai-sctp-ngap` is the only crate that depends on ONWAI_ngap, and it never
sends NGAP by itself: undecodable input and lost associations are handed to the application as events.

## Where `unsafe` lives

Only in `crates/sctp-sys`, in three places, each block with a `// SAFETY:` comment:

* `sys.rs`: the syscall wrappers (`socket`, `bind`, `accept4`, `setsockopt`/`getsockopt`, `sendmsg`/`recvmsg` with
  control messages, `getsockname`, `poll`, `shutdown`, `SO_LINGER`);
* `types.rs`: the `Pod` marker (plain data that may be copied to and from the kernel byte for byte) and a zero-initialiser;
* `reactor.rs`: registering a descriptor with tokio (`AsyncFd::register_with_interest` is `unsafe` by tokio's contract; an
  `OwnedFd` satisfies it).

`unsafe_code = "deny"` is set for the whole workspace and `sctp-sys` allows it; the other crates are `forbid`.

## Why one-to-one sockets

An association is a `SOCK_STREAM` socket. `accept()` yields one descriptor per peer, so each association has its own
readiness, back-pressure and lifetime and maps onto a task. The one-to-many style (`SOCK_SEQPACKET`, association ids,
peel-off) would need a demultiplexer and gains nothing for N2, where every gNB is a long-lived peer.

Consequence found by measurement (Linux 6.17): `SCTP_ABORT` / `SCTP_EOF` in the send flags are refused with `EINVAL` on
one-to-one sockets. A graceful close is `shutdown(SHUT_WR)`; an abort is `SO_LINGER` 0 followed by closing the descriptor,
which is why `abort(self)` consumes the association and a shared one aborts when its last handle is dropped
(`abort_on_drop`).

Closing by dropping is not always graceful: if received user data is still unread, the kernel sends an ABORT instead of a SHUTDOWN and the
peer sees `CommLost` (an unread notification does not count). Measured on Linux 6.17 and pinned by
`dropping_with_unread_data_aborts_but_shutdown_stays_graceful`. Call `shutdown().await` first when the close must be graceful.

## The receive path

`recvmsg` returns one SCTP message in pieces when the buffer is smaller than the message (only the last piece carries
`MSG_EOR`) and returns notifications with `MSG_NOTIFICATION`. `SctpAssociation::recv`:

1. takes the receive lock (an async mutex that also owns the reassembly state);
2. waits for readiness, calls `recvmsg` into a 64 KiB scratch buffer, and feeds the piece to the `Reassembler`;
3. returns when the reassembler completes a message (`Event::Message`), a notification (`Event::Notification`), an oversize
   message (`Error::MessageTooLarge`, the message is discarded to its end so the stream stays in sync) or the end of the
   association (`Error::Closed`).

The only suspension point is the readiness wait, and all partial state is in the association, so dropping the future
loses nothing (**cancel-safe**; tested by cancelling hundreds of times in the middle of a message). `send` takes no lock:
`sendmsg` is atomic per message, so any number of tasks can write.

## Notifications

The crate subscribes to association change, peer address change, send failed, remote error, shutdown and partial delivery
(`SCTP_EVENT`). They arrive as typed values from a pure parser (`parse_notification`) that is tested on hand-built
buffers, on every truncation of them, and on random garbage.

## PPID

The kernel carries the payload protocol identifier as an opaque 32-bit word that the application must put in network
order. `SctpSndinfo::new` / `SctpRcvinfo::ppid` do the conversion once, in `sctp-sys`, so everything above sees host
order (60 for NGAP). A test with a raw peer checks both directions.

## The NGAP adapter

* `NgapAssociation` wraps an `SctpAssociation`: `send_pdu` encodes with `encode_pdu` and sends ordered with PPID 60;
  `recv_pdu` decodes with `decode_pdu_with` and returns `NgapEvent::{Pdu, Invalid, ForeignPpid, TooLarge, Restarted,
  AssociationLost, Notification}`.
* `UeStreamMap` picks the stream of a UE-associated message (`PerUeHash`, `RoundRobinPinned`, `AllOnZero`); stream 0 is
  for non-UE-associated signalling. A single negotiated stream puts everything on 0.
* `NgapServer` admits associations (peer allow-list, `max_associations`) *before* the application sees them; refused peers
  are aborted.
* `ManagedClient` runs `Connecting -> Up -> Lost -> back-off -> Connecting` in a task and reports `Up { generation }`,
  `Down`, `ConnectFailed`, `GaveUp`; `update_peers` reconnects only when the set of AMF addresses changes.

Everything that must be decided with NGAP state (answering NG Setup, building the Error Indication from
`DecodeError::error_indication`, dropping per-gNB state) stays in the application.
