#!/bin/bash
# Differential test: byte-compare the Rust translation core against the C.
#
#   1. tests/nat64.rs gen_corpus   -- generate a packet corpus with the ported
#      fuzzer (xorshift RNG + generators are byte-exact ports of
#      test/unit_nat64.c, so either side can replay the same corpus).
#   2. cdiff/dump_nat64            -- replay the corpus through the *C* core,
#      dumping every datagram written to the tun device.
#   3. tests/nat64.rs replay_corpus -- replay the same corpus through the Rust
#      core, dumping the same format.
#   4. compare the two dumps byte-for-byte.
#
# usage: cdiff/run.sh [iters-per-scenario]
set -e
cd "$(dirname "$0")/../.."
ITER="${1:-2000}"
OUT=/tmp/opencode
mkdir -p "$OUT"

echo "== building C harness"
gcc -Wall -O1 -g -I. -o tayga-rs/cdiff/dump_nat64 \
    tayga-rs/cdiff/dump_nat64.c nat64.c addrmap.c conffile.c dynamic.c

echo "== generating corpus ($ITER iters/scenario)"
TAYGA_NAT64_ITERS=$ITER nix-shell --run \
    'TAYGA_CORPUS_OUT=/tmp/opencode/corpus.bin cargo test --test nat64 gen_corpus -- --ignored' \
    > /dev/null

echo "== running C core"
./tayga-rs/cdiff/dump_nat64 "$OUT/corpus.bin" "$OUT/c_dump.bin"

echo "== running Rust core"
TAYGA_CORPUS_IN="$OUT/corpus.bin" TAYGA_DUMP_OUT="$OUT/rs_dump.bin" nix-shell --run \
    'cargo test --test nat64 replay_corpus -- --ignored' > /dev/null

echo "== comparing"
python3 tayga-rs/cdiff/compare.py "$OUT/c_dump.bin" "$OUT/rs_dump.bin"
