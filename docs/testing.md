# Testing

## What needs what

| Test group | Needs | Where |
|---|---|---|
| Constants and structure layouts against the kernel header | nothing at test time (the golden table is committed) | `sctp-sys/tests/abi.rs` |
| Address layouts, notification parser, config, back-off schedule, reassembler, stream map | nothing | unit tests and `onwai-sctp/tests/{config,notify,reconnect}.rs` |
| Kernel option round trips, associations, notifications, multi-homing, cancel-safety, back-pressure | the kernel `sctp` module | `sctp-sys/tests/kernel.rs`, `onwai-sctp/tests/{socket,assoc}.rs` |
| NGAP over SCTP (NG Setup, sample PDUs, supervised client) | the kernel module and network access to the public ONWAI_ngap repository (or the local override) | `onwai-sctp-ngap/tests/` |

Without the kernel module the kernel-backed tests print `SKIPPED: ...` and pass. **When the `CI` environment variable is
set they fail instead**, so a CI runner that forgot `modprobe sctp` cannot go green by skipping everything.

```bash
sudo modprobe sctp                                     # Ubuntu: sudo apt install linux-modules-extra-$(uname -r)
cargo test --workspace --all-features -j2
cargo test -p sctp-sys -p onwai-sctp -j2               # light: does not build ONWAI_ngap
cargo test -p onwai-sctp-ngap -j2                      # builds ngap-types (about 660 MB peak)
```

SCTP sockets need no root. Multi-homing tests use `127.0.0.1` and `127.0.0.2`, both loopback on Linux.

## Regenerating the ABI table

`crates/sctp-sys/tests/abi_golden.txt` is produced from the installed `linux/sctp.h`:

```bash
tools/dump_abi.sh        # compiles tools/dump_abi.c with the system C compiler and rewrites the golden file
```

When adding a constant or a structure, edit three places: `consts.rs` / `types.rs`, `tools/dump_abi.c`,
`tests/abi.rs`; the test compares the two tables line by line.

## Stress

The kernel-backed tests are timing-sensitive on a small machine. Run a test binary in a loop to look for flakiness; every
test wraps its body in a 20 s timeout, so a bug fails fast instead of hanging.

## Looking at the wire

```bash
dumpcap -i lo -f sctp -w n2.pcap                       # then: cargo run -p onwai-sctp-ngap --example amf_server / ocu_client
```

`dumpcap` (Wireshark) runs without root for members of the `wireshark` group; `sudo tcpdump -i lo -w n2.pcap sctp` does the same with root.
Stop the capture with Ctrl-C. The file is classic nanosecond pcap when written with `-P`, pcapng otherwise.

Open the capture in Wireshark with the display filter `ngap`: the DATA chunks must show payload protocol identifier 60,
NG Setup on stream 0 and UE-associated messages on a stream >= 1.
