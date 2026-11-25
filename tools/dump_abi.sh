#!/bin/sh
# Regenerates crates/sctp-sys/tests/abi_golden.txt from the installed kernel header /usr/include/linux/sctp.h.
# Needs a C compiler. Run from the repository root after changing constants or structs in sctp-sys.
set -eu
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cc -Wall -o "$tmp/dump_abi" tools/dump_abi.c
"$tmp/dump_abi" > crates/sctp-sys/tests/abi_golden.txt
wc -l crates/sctp-sys/tests/abi_golden.txt
