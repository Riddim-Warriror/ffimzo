#!/usr/bin/env bash
#
# WO32a — generate the pre-rename compatibility-oracle fixtures.
#
# Run from the repo root with the verified 1.99.1 toolchain and the built
# release binary. The *plaintext* fixtures and the on-disk utility outputs are
# deterministic; the encrypted containers are NOT (fresh random salt + base
# nonce on every encryption), so the committed bytes under `fixtures/containers/`
# are the frozen reference and `fixtures.sha256` records them as generated.
#
#   export PATH="$HOME/.rustup/toolchains/stable-aarch64-unknown-linux-gnu/bin:$PATH"
#   unset RUSTC RUSTC_WRAPPER RUSTC_WORKSPACE_WRAPPER
#   cargo build --locked --offline --release -p omziff-cli
#   bash docs/security/evidence/wo32a/generate-fixtures.sh
#
# Everything it writes lives under docs/security/evidence/wo32a/fixtures/.
# The transient round-trip checks use a scratch dir that is removed on exit.

set -uo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../../../.." && pwd)"
cd "$ROOT"
E="$ROOT/docs/security/evidence/wo32a"
FIX="$E/fixtures"
BIN="$ROOT/target/release/omziff"
LOG="$E/fixture-generation.log"
CHUNK=65536

if [[ ! -x "$BIN" ]]; then
    echo "FATAL: missing release binary $BIN" >&2
    exit 2
fi

WORK="$(mktemp -d "${TMPDIR:-/tmp}/wo32a-fixgen.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

: >"$LOG"
run() {
    printf '$ %s\n' "$*" >>"$LOG"
    "$@" >>"$LOG" 2>&1
    local rc=$?
    printf 'EXIT_CODE=%s\n\n' "$rc" >>"$LOG"
    return $rc
}

rm -rf "$FIX"
mkdir -p "$FIX/plain" "$FIX/containers/aes256gcm" "$FIX/containers/xchacha20poly1305" \
         "$FIX/negatives" "$FIX/split" "$FIX/append" "$FIX/decoy/decoys"

printf 'wo32a-compat-oracle\n' >"$FIX/pw.txt"
PW="$FIX/pw.txt"

# --- deterministic plaintexts (long-period LCG byte stream) -------------------
# The pattern MUST have a period longer than a chunk/part, otherwise every full
# chunk would be identical and a chunk-boundary bug could hide. 32-bit LCG,
# byte = bits 16..23: period 2^31, so no two 64 KiB blocks repeat.
python3 - "$FIX/plain" "$CHUNK" <<'PY'
import os
import sys

out, chunk = sys.argv[1], int(sys.argv[2])
sizes = {
    "empty.bin": 0,
    "one-byte.bin": 1,
    "chunk-65536.bin": chunk,             # exactly one chunk
    "chunk-plus-1.bin": chunk + 1,        # one chunk + a 1-byte tail
    "multi-chunk.bin": 4 * chunk + 7,     # several chunks + a partial tail
}
for name, n in sizes.items():
    state = 0x2545F491
    buf = bytearray()
    for _ in range(n):
        state = (1103515245 * state + 12345) & 0x7FFFFFFF
        buf.append((state >> 16) & 0xFF)
    with open(os.path.join(out, name), "wb") as fh:
        fh.write(bytes(buf))
    print(f"{name}: {n} bytes")
PY

# --- encrypt: both ciphers x five sizes, production defaults -------------------
for name in empty.bin one-byte.bin chunk-65536.bin chunk-plus-1.bin multi-chunk.bin; do
    stem="${name%.bin}"
    run "$BIN" encrypt "$FIX/plain/$name" -o "$FIX/containers/aes256gcm/$stem.omziff" \
        --cipher aes256gcm --password-file "$PW" || exit 1
    run "$BIN" encrypt "$FIX/plain/$name" -o "$FIX/containers/xchacha20poly1305/$stem.omziff" \
        --cipher xchacha20poly1305 --password-file "$PW" || exit 1
done

# --- round-trip every container byte-for-byte ---------------------------------
printf '## decrypt round-trip (must be byte-identical)\n\n' >>"$LOG"
for cipher in aes256gcm xchacha20poly1305; do
    for name in empty.bin one-byte.bin chunk-65536.bin chunk-plus-1.bin multi-chunk.bin; do
        stem="${name%.bin}"
        out="$WORK/$cipher-$stem.out"
        "$BIN" decrypt "$FIX/containers/$cipher/$stem.omziff" -o "$out" --password-file "$PW" >>"$LOG" 2>&1
        rc=$?
        if [[ $rc -eq 0 ]] && cmp -s "$FIX/plain/$name" "$out"; then
            printf 'PASS decrypt round-trip %s/%s\n' "$cipher" "$stem" >>"$LOG"
        else
            printf 'FAIL decrypt round-trip %s/%s (exit %s)\n' "$cipher" "$stem" "$rc" >>"$LOG"
            exit 1
        fi
    done
done

# --- negative cases: wrong password and a tampered byte (both must FAIL) -------
printf '\n## negative cases (must exit 2 and publish nothing)\n\n' >>"$LOG"
for cipher in aes256gcm xchacha20poly1305; do
    printf 'wrong password\n' >"$WORK/wrong.txt"
    run "$BIN" decrypt "$FIX/containers/$cipher/multi-chunk.omziff" -o "$WORK/wrong.out" \
        --password-file "$WORK/wrong.txt"
    [[ -e "$WORK/wrong.out" ]] && { echo "FAIL: wrong-password published output" >>"$LOG"; exit 1; }

    tam="$FIX/negatives/$cipher-multi-chunk.tampered.omziff"
    cp "$FIX/containers/$cipher/multi-chunk.omziff" "$tam"
    if [[ "$cipher" == aes256gcm ]]; then off=64; else off=76; fi   # first ciphertext byte
    b=$(dd if="$tam" bs=1 skip="$off" count=1 2>/dev/null | od -An -tu1 | tr -d ' ')
    printf "\\$(printf '%03o' "$((b ^ 0x01))")" | dd of="$tam" bs=1 seek="$off" count=1 conv=notrunc 2>/dev/null
    run "$BIN" decrypt "$tam" -o "$WORK/tam.out" --password-file "$PW"
    [[ -e "$WORK/tam.out" ]] && { echo "FAIL: tampered decrypt published output" >>"$LOG"; exit 1; }
done

# --- split (omsf v1): manifest + parts, then a merge round-trip ---------------
python3 -c "import sys
s=0x1234567
b=bytearray()
for _ in range(100000):
    s=(1103515245*s+12345)&0x7FFFFFFF
    b.append((s>>16)&0xFF)
open(sys.argv[1],'wb').write(bytes(b))" "$FIX/split/split-in.bin"
run "$BIN" split "$FIX/split/split-in.bin" --part-size 32K || exit 1
run "$BIN" merge "$FIX/split/split-in.bin.omsf" -o "$WORK/split-out.bin" --force || exit 1
cmp -s "$FIX/split/split-in.bin" "$WORK/split-out.bin" \
    && printf 'PASS merge round-trip (omsf)\n' >>"$LOG" \
    || { printf 'FAIL merge round-trip (omsf)\n' >>"$LOG"; exit 1; }

# --- append (oapx v1): two records, then --list + extract round-trip ----------
printf 'appended-one\n' >"$FIX/append/one.txt"
python3 -c "import sys
s=0x7654321
b=bytearray()
for _ in range(4096):
    s=(1103515245*s+12345)&0x7FFFFFFF
    b.append((s>>16)&0xFF)
open(sys.argv[1],'wb').write(bytes(b))" "$FIX/append/two.bin"
printf 'carrier-payload-for-wo32a\n' >"$FIX/append/carrier.bin"
run "$BIN" append "$FIX/append/carrier.bin" "$FIX/append/one.txt" "$FIX/append/two.bin" || exit 1
# The chain-record listing is the append "manifest":
"$BIN" append --list "$FIX/append/carrier.bin" >"$FIX/append/list.txt" 2>&1
printf '$ omziff append --list fixtures/append/carrier.bin > fixtures/append/list.txt\nEXIT_CODE=%s\n\n' "$?" >>"$LOG"
run "$BIN" append "$FIX/append/carrier.bin" --extract --original -o "$WORK/ap-orig" --force || exit 1
run "$BIN" append "$FIX/append/carrier.bin" --extract --index 1 -o "$WORK/ap-1" --force || exit 1
if cmp -s "$WORK/ap-orig" <(printf 'carrier-payload-for-wo32a\n') && cmp -s "$WORK/ap-1" "$FIX/append/one.txt"; then
    printf 'PASS append extract original + record 1 byte-exact\n' >>"$LOG"
else
    printf 'FAIL append extract\n' >>"$LOG"
    exit 1
fi

# --- decoy: four filler files + manifest (obfuscation, not protection) --------
run "$BIN" decoy --root "$FIX/decoy/decoys" --count 4 --min-size 1K --max-size 2K \
    --manifest "$FIX/decoy/decoys.decoy-manifest" --yes || exit 1

echo "fixtures written under $FIX" | tee -a "$LOG"
