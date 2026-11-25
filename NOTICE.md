# NOTICE

ONWAI_sctp
Copyright 2026 the ONWAI_sctp contributors. The code in this repository is licensed under the
Apache License, Version 2.0 (see [`LICENSE`](LICENSE)).

## Referenced material (not vendored, not copied)

This repository implements behaviour described in the documents below. None of their text is included here; they are
named so that readers can check the code against them.

- 3GPP TS 38.413, "NG-RAN; NG Application Protocol (NGAP)", Release 19 (clauses 5, 6, 8.7, 9.3.2.9, 9.3.2.10)
- 3GPP TS 38.412, "NG-RAN; NG signalling transport" (SCTP PPID, port and stream usage; **not in the local spec folder,
  so the rules taken from it are marked "verify" in the code and docs**)
- 3GPP TS 33.501, "Security architecture and procedures for 5G System" (N2 protection; out of scope here)
- IETF RFC 9260 / RFC 4960 (SCTP), RFC 6458 (SCTP sockets API)
- Linux kernel UAPI header `linux/sctp.h` (constants and structure layouts; `sctp-sys` re-states them by hand and a test
  compares them with the installed header)

> © 2026, 3GPP Organizational Partners (ARIB, ATIS, CCSA, ETSI, TSDSI, TTA, TTC). All rights reserved. IETF documents are
> © IETF Trust.

Those documents are not covered by this repository's Apache-2.0 licence. Where this repository and a specification
disagree, the specification wins.
