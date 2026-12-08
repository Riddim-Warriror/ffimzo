#!/usr/bin/env bash
#
# scripts/cli_acceptance.sh — black-box acceptance run for the `ffimzo` CLI.
#
# Reproduces, as a repeatable repo artifact, the independent checks the
# orchestrator ran by hand against the built binary (see
# docs/security/04_phase5_orchestrator_verification.md):
#
#   1. encrypt            exit 0 and the container size matches the format
#   2. canary absence     the plaintext canary string never appears in the container
#   3. round-trip         decrypt reproduces the plaintext byte-for-byte
#   4. wrong password     exit 2 and NO plaintext file is written
#   5. tampered byte      exit 2 and NO plaintext file is written
#   6. truncation         rejected, and NO plaintext file is written
#   7. info               prints header fields with no password
#   8. distinct output    two encryptions of the same file differ (fresh salt/nonce)
#   9. temp hygiene       no leftover temp / partial / fallback-directory files
#  10. killed decrypt     a SIGKILL mid-stream leaves NO new directory entry at all
#                         (the regression test for security review finding F3)
#  11. pipe input         a container on stdin (`/dev/stdin`) decrypts round-trip
#                         (regression for re-review defect D1: a pipe's st_size is
#                         0, so the container-size pre-checks must not run on it)
#  12. fifo input         the same through a real FIFO — a second non-regular input
#                         class, and a *named* one
#  13. deletion safety    dry-run, JSONL, confirmation refusal, outside-link canary
#                         (no destructive CLI deletion calls)
#  14. split/merge        `ffimzo split` -> `ffimzo merge` round-trips byte-exact
#                         and a tampered part fails naming the part with no output
#                         (the omsf v1 format — ffimzo's own, not .oss/.omf)
#  15. append             `ffimzo append` records two files, `--list` verifies the
#                         chain, the original payload and a record extract
#                         byte-exact; a tampered payload fails `--list` and extracts
#                         nothing; a truncated chain is refused with the target
#                         unchanged (the oapx v1 format — our own, NOT Omziff's)
#  16. decoy              `ffimzo decoy` is a dry run by default, writes only with
#                         --yes, never overwrites (a second run refuses on the
#                         existing manifest and adds nothing), and --remove deletes
#                         exactly the set the manifest lists
#  17. pgp                `ffimzo pgp` encrypts pasted text to an armored public
#                         key and back, byte-exact; a wrong secret key exits 2
#                         with no output; a corrupted CRC24 footer is refused
#                         (exit 1) naming the checksum; an unsupported-algorithm
#                         recipient is refused with nothing written (test keys
#                         only, committed gpg 2.4.7 fixtures; no network)
#
# It drives the real binary only; it does not inspect internals and does not
# reuse the crate tests. Fast Argon2id parameters are used so the run is quick —
# the container *format* is identical to production, only the KDF cost is lower.
#
# Usage:
#   scripts/cli_acceptance.sh [path-to-ffimzo-binary]
#
# The binary path may also be set via $FFIMZO_BIN (or the pre-rename $OMZIFF_BIN
# alias). If it is missing, the script builds it with `cargo build -p ffimzo-cli`
# unless FFIMZO_NO_BUILD=1 (or the legacy OMZIFF_NO_BUILD=1).
# $PYTHON (default `python3`) is used only to flip a tampered byte portably.
#
# Exit status: 0 if every check passed, 1 otherwise. One PASS/FAIL line per check.

set -uo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="${1:-${FFIMZO_BIN:-${OMZIFF_BIN:-$ROOT/target/debug/ffimzo}}}"

if [[ ! -x "$BIN" ]]; then
    if [[ "${FFIMZO_NO_BUILD:-${OMZIFF_NO_BUILD:-0}}" == "1" ]]; then
        echo "FATAL: ffimzo binary is not executable: $BIN" >&2
        exit 2
    fi
    echo "# building $BIN ..."
    if ! cargo build --manifest-path "$ROOT/Cargo.toml" -p ffimzo-cli --bin ffimzo >/dev/null; then
        echo "FATAL: cargo build failed" >&2
        exit 2
    fi
fi

WORK="$(mktemp -d "${TMPDIR:-/tmp}/ffimzo-accept.XXXXXX")"
trap 'rm -rf "$WORK"' EXIT

# The temp-hygiene scan, shared with its self-test. It recognises both the
# current and the pre-rename temp prefixes (WO32b), so the check below cannot
# pass vacuously.
# shellcheck source=scripts/temp_hygiene.sh
source "$ROOT/scripts/temp_hygiene.sh"

PW="$WORK/pw.txt"
WRONG="$WORK/wrong.txt"
printf 'correct horse battery staple\n' >"$PW"
printf 'not the password\n' >"$WRONG"

# A unique plaintext marker that must never appear in ciphertext.
CANARY="OMZIFF-ACCEPTANCE-CANARY-6b1f9c"
PT="$WORK/plain.bin"
CONT="$WORK/cipher.ffimzo"
CONT2="$WORK/cipher2.ffimzo"
OUT="$WORK/decrypted.bin"
CHUNK=65536
AES_HEADER=64 # 52 fixed + 12-byte nonce
KDF=(--argon2-memory-kib 64 --argon2-iterations 1 --argon2-parallelism 1)

# Deterministic-ish payload: random body plus the canary near the end.
head -c 300000 /dev/urandom >"$PT"
printf '%s' "$CANARY" >>"$PT"

PASS=0
FAIL=0
ok() { printf 'PASS  %s\n' "$1"; PASS=$((PASS + 1)); }
bad() { printf 'FAIL  %s\n' "$1"; FAIL=$((FAIL + 1)); }

echo "# ffimzo CLI acceptance — binary: $BIN"
echo "# workdir: $WORK"
echo

# ---------------------------------------------------------------- 1. encrypt --
"$BIN" encrypt "$PT" -o "$CONT" --chunk-size "$CHUNK" "${KDF[@]}" \
    --password-file "$PW" >"$WORK/enc.log" 2>&1
enc_rc=$?
ptlen=$(stat -c %s "$PT")
nchunks=$(((ptlen + CHUNK - 1) / CHUNK))
expect=$((AES_HEADER + ptlen + nchunks * 16 + 16))
if [[ $enc_rc -eq 0 && -f "$CONT" ]]; then
    actual=$(stat -c %s "$CONT")
    if [[ "$actual" -eq "$expect" ]]; then
        ok "1 encrypt: exit 0, container $actual bytes (plaintext $ptlen + ${AES_HEADER}B header + ${nchunks}x16B chunk tags + 16B final tag)"
    else
        bad "1 encrypt: container $actual bytes, expected $expect"
    fi
else
    bad "1 encrypt: exit $enc_rc"
    sed 's/^/      /' "$WORK/enc.log"
fi

# ----------------------------------------------------------- 2. canary leaks --
if [[ -f "$CONT" ]] && ! LC_ALL=C grep -a -F -q -- "$CANARY" "$CONT"; then
    ok "2 canary: plaintext marker absent from the container"
else
    bad "2 canary: marker present in the container (plaintext leaked)"
fi

# ------------------------------------------------------------- 3. round-trip --
"$BIN" decrypt "$CONT" -o "$OUT" --password-file "$PW" >/dev/null 2>&1
dec_rc=$?
if [[ $dec_rc -eq 0 && -f "$OUT" ]] && cmp -s "$PT" "$OUT"; then
    digest=$(sha256sum "$PT" | cut -c1-16)
    ok "3 round-trip: decrypt exit 0, plaintext byte-identical (sha256 $digest…)"
else
    bad "3 round-trip: exit $dec_rc or plaintext mismatch"
fi

# --------------------------------------------------------- 4. wrong password --
WOUT="$WORK/wrong.out"
"$BIN" decrypt "$CONT" -o "$WOUT" --password-file "$WRONG" >/dev/null 2>&1
rc=$?
if [[ $rc -eq 2 && ! -e "$WOUT" ]]; then
    ok "4 wrong password: exit 2, no plaintext file produced"
else
    bad "4 wrong password: exit $rc, output present=$([[ -e "$WOUT" ]] && echo yes || echo no)"
fi

# -------------------------------------------------------- 5. tampered ciphertext
# Flip one bit of the first ciphertext byte (immediately after the header).
TAM="$WORK/tampered.ffimzo"
cp "$CONT" "$TAM"
off=$AES_HEADER
b=$(dd if="$TAM" bs=1 skip="$off" count=1 2>/dev/null | od -An -tu1 | tr -d ' ')
nb=$((b ^ 0x01))
printf "\\$(printf '%03o' "$nb")" | dd of="$TAM" bs=1 seek="$off" count=1 conv=notrunc 2>/dev/null
TOUT="$WORK/tampered.out"
"$BIN" decrypt "$TAM" -o "$TOUT" --password-file "$PW" >/dev/null 2>&1
rc=$?
if [[ $rc -eq 2 && ! -e "$TOUT" ]]; then
    ok "5 tampered ciphertext byte: exit 2, no plaintext file produced"
else
    bad "5 tampered ciphertext byte: exit $rc, output present=$([[ -e "$TOUT" ]] && echo yes || echo no)"
fi

# ------------------------------------------------------------- 6. truncation --
total=$(stat -c %s "$CONT")
TR="$WORK/truncated.ffimzo"
TR2="$WORK/truncated_mid.ffimzo"
head -c $((total - 1)) "$CONT" >"$TR"    # drop the final tag
head -c $((AES_HEADER + 100)) "$CONT" >"$TR2" # cut inside the first chunk
TROUT="$WORK/truncated.out"
"$BIN" decrypt "$TR" -o "$TROUT" --password-file "$PW" >/dev/null 2>&1
rc1=$?
rc2=0
"$BIN" decrypt "$TR2" -o "$TROUT" --password-file "$PW" >/dev/null 2>&1
rc2=$?
if [[ $rc1 -ne 0 && $rc2 -ne 0 && ! -e "$TROUT" ]]; then
    ok "6 truncation: rejected (missing-tag exit $rc1, mid-chunk exit $rc2), no plaintext file"
else
    bad "6 truncation: exit $rc1/$rc2, output present=$([[ -e "$TROUT" ]] && echo yes || echo no)"
fi

# ----------------------------------------------- 7. info without the password --
info_out=$("$BIN" info "$CONT" 2>&1)
irc=$?
if [[ $irc -eq 0 ]] &&
    grep -q 'magic:  *OMZIFF' <<<"$info_out" &&
    grep -q 'format version:  *1' <<<"$info_out" &&
    grep -q 'cipher:  *AES-256-GCM' <<<"$info_out" &&
    grep -q 'chunks:  *' <<<"$info_out"; then
    ok "7 info: header fields printed with no password"
else
    bad "7 info: exit $irc or unexpected output"
    sed 's/^/      /' <<<"$info_out"
fi

# ------------------------------------------------------ 8. distinct containers --
"$BIN" encrypt "$PT" -o "$CONT2" --chunk-size "$CHUNK" "${KDF[@]}" \
    --password-file "$PW" >/dev/null 2>&1
if [[ -f "$CONT2" ]] && ! cmp -s "$CONT" "$CONT2"; then
    ok "8 distinct containers: two encryptions of the same file differ (fresh salt + nonce)"
else
    bad "8 distinct containers: the two containers are identical"
fi

# ----------------------------------------------------------- 9. temp hygiene --
stray_tmp=$(temp_hygiene_scan "$WORK")
stray_out=$(find "$WORK" -maxdepth 1 \( -name 'wrong.out' -o -name 'tampered.out' -o -name 'truncated.out' \) -print)
if [[ -z "$stray_tmp" && -z "$stray_out" ]]; then
    ok "9 temp hygiene: no leftover temp or partial files in the work directory"
else
    bad "9 temp hygiene: leftovers:${stray_tmp:+ temp=$stray_tmp}${stray_out:+ partial=$stray_out}"
fi

# --------------------------------------------------- 10. killed decrypt (F3) --
# Security review finding F3: an abruptly terminated decrypt used to leave a
# sibling temp file — full of unauthenticated plaintext — in the destination
# directory, because cleanup depended on `Drop`. The temp file now has no
# directory entry at all until the write has succeeded, so a SIGKILL at any point
# before that must leave the destination directory exactly as it was.
#
# The kill is timed from the child's own progress (bytes read, from
# /proc/<pid>/io), not from a sleep, so the check does not depend on how fast the
# host or the build profile is.
KILLDIR="$WORK/killdest"
BIG="$WORK/big.bin"
BIGC="$WORK/big.ffimzo"
mkdir -p "$KILLDIR"
head -c 4000000 /dev/zero >"$BIG"
"$BIN" encrypt "$BIG" -o "$BIGC" --chunk-size "$CHUNK" "${KDF[@]}" \
    --password-file "$PW" >/dev/null 2>&1
big_rc=$?

"$BIN" decrypt "$BIGC" -o "$KILLDIR/target.bin" --password-file "$PW" >/dev/null 2>&1 &
kpid=$!
streaming=no
if [[ -r /proc/self/io ]]; then
    for _ in $(seq 1 2000); do # normally a few milliseconds; 2000 x 5ms is the cap
        rchar=$(awk '/^rchar:/{print $2}' "/proc/$kpid/io" 2>/dev/null)
        if [[ -n "${rchar:-}" && "$rchar" -gt 128 ]]; then
            streaming=yes
            break
        fi
        kill -0 "$kpid" 2>/dev/null || break
        sleep 0.005
    done
else
    # No /proc: fall back to a fixed delay long enough for the KDF and the first
    # chunk read on any plausible host.
    sleep 1
    streaming=assumed
fi
alive=no
kill -0 "$kpid" 2>/dev/null && alive=yes
kill -9 "$kpid" 2>/dev/null
wait "$kpid" 2>/dev/null
leftover=$(ls -A "$KILLDIR" | tr '\n' ' ')
if [[ $big_rc -eq 0 && "$streaming" != no && "$alive" == yes && -z "$leftover" ]]; then
    ok "10 killed decrypt: SIGKILL mid-stream ($(stat -c %s "$BIGC")-byte container, child alive at kill) left the destination directory empty"
else
    bad "10 killed decrypt: streaming=$streaming alive_at_kill=$alive leftover='$leftover' target=$([[ -e "$KILLDIR/target.bin" ]] && echo present || echo absent)"
fi

# ------------------------------------------------------- 11. pipe input (D1) --
# Re-review defect D1: the container-size pre-checks were applied to every input,
# and a pipe's st_size is 0, so a container on stdin was refused with "declared
# plaintext length 300031 bytes cannot fit in this 0-byte file". A pipe, FIFO or
# character device has no length: the checks must be skipped there (the KDF cost
# policy and the output-size policy still apply), and the tool must say so.
PIPEOUT="$WORK/pipe.out"
cat "$CONT" | "$BIN" decrypt /dev/stdin -o "$PIPEOUT" --password-file "$PW" \
    >"$WORK/pipe.log" 2>&1
rc=$?
if [[ $rc -eq 0 && -f "$PIPEOUT" ]] && cmp -s "$PT" "$PIPEOUT"; then
    if grep -q 'not a regular file' "$WORK/pipe.log"; then
        ok "11 pipe input: /dev/stdin decrypts round-trip and the stream caveat is stated"
    else
        bad "11 pipe input: decrypted, but the unavailable pre-check was not stated"
    fi
else
    bad "11 pipe input: exit $rc, output present=$([[ -e "$PIPEOUT" ]] && echo yes || echo no)"
    sed 's/^/      /' "$WORK/pipe.log"
fi

# -------------------------------------------------------- 12. fifo input (D1) --
# The same input class, but *named*: a FIFO in the destination directory.
FIFO="$WORK/in.fifo"
FIFOOUT="$WORK/fifo.out"
mkfifo "$FIFO" 2>/dev/null
( cat "$CONT" >"$FIFO" ) &
writer=$!
"$BIN" decrypt "$FIFO" -o "$FIFOOUT" --password-file "$PW" >"$WORK/fifo.log" 2>&1
rc=$?
kill "$writer" 2>/dev/null
wait "$writer" 2>/dev/null
if [[ $rc -eq 0 && -f "$FIFOOUT" ]] && cmp -s "$PT" "$FIFOOUT"; then
    ok "12 fifo input: a container read from a FIFO decrypts round-trip"
else
    bad "12 fifo input: exit $rc, output present=$([[ -e "$FIFOOUT" ]] && echo yes || echo no)"
    sed 's/^/      /' "$WORK/fifo.log"
fi

echo
if "${PYTHON:-python3}" "$ROOT/scripts/shred_acceptance.py" "$BIN"; then
    ok "13 deletion safety: non-destructive acceptance checks"
else
    bad "13 deletion safety: dry-run/confirmation/log/link regression"
fi

# --------------------------------------------------- 14. split/merge (omsf) --
# ffimzo's own split format: split -> merge round-trips byte-for-byte, and
# a tampered part fails with no output file.
SPLITIN="$WORK/split-in.bin"
SPLITMF="$WORK/split-in.bin.omsf"
SPLITOUT="$WORK/split-out.bin"
head -c 300000 /dev/urandom >"$SPLITIN"
"$BIN" split "$SPLITIN" --part-size 4K >"$WORK/split.log" 2>&1
s_rc=$?
nparts=$(find "$WORK" -maxdepth 1 -name 'split-in.bin.omsf.part*' | wc -l)
"$BIN" merge "$SPLITMF" -o "$SPLITOUT" >"$WORK/merge.log" 2>&1
m_rc=$?
roundtrip="no"
if [[ $m_rc -eq 0 && -f "$SPLITOUT" ]] && cmp -s "$SPLITIN" "$SPLITOUT"; then
    roundtrip="yes"
fi
# Tamper with part 1, assert the merge fails and writes no output.
TAMOUT="$WORK/split-tampered.out"
b=$(dd if="$SPLITMF.part001" bs=1 skip=0 count=1 2>/dev/null | od -An -tu1 | tr -d ' ')
nb=$((b ^ 0x01))
printf "\\$(printf '%03o' "$nb")" | dd of="$SPLITMF.part001" bs=1 seek=0 count=1 conv=notrunc 2>/dev/null
"$BIN" merge "$SPLITMF" -o "$TAMOUT" >"$WORK/merge-tampered.log" 2>&1
t_rc=$?
if [[ $s_rc -eq 0 && $nparts -gt 1 && "$roundtrip" == yes && $t_rc -ne 0 && ! -e "$TAMOUT" ]] &&
    grep -q 'failed verification' "$WORK/merge-tampered.log"; then
    ok "14 split/merge: $nparts parts round-trip byte-exact; a tampered part fails naming the part with no output"
else
    bad "14 split/merge: split_rc=$s_rc parts=$nparts roundtrip=$roundtrip tamper_rc=$t_rc tampered_out=$([[ -e "$TAMOUT" ]] && echo present || echo absent)"
fi

# ------------------------------------------------------- 15. append (oapx v1) --
# ffimzo's own append framing: the original payload stays recoverable, a
# tampered payload fails verification, and a truncated chain is refused without
# touching the target.
APC="$WORK/carrier.bin"
AP1="$WORK/ap-one.enc"
AP2="$WORK/ap-two.txt"
printf 'carrier payload' >"$APC"
printf 'carrier payload' >"$WORK/ap-original.expected"
printf 'appended-one' >"$AP1"
printf 'two\n' >"$AP2"
"$BIN" append "$APC" "$AP1" "$AP2" >"$WORK/append.log" 2>&1
a_rc=$?
"$BIN" append --list "$APC" >"$WORK/append-list.log" 2>&1
al_rc=$?
ap_original_ok=no
"$BIN" append "$APC" --extract --original -o "$WORK/ap-original" >/dev/null 2>&1 &&
    cmp -s "$WORK/ap-original" "$WORK/ap-original.expected" && ap_original_ok=yes
ap_record_ok=no
"$BIN" append "$APC" --extract --index 1 -o "$WORK/ap-record1" >/dev/null 2>&1 &&
    cmp -s "$WORK/ap-record1" "$AP1" && ap_record_ok=yes
# Tamper with the first appended payload: --list must fail and extraction must
# publish nothing.
b=$(dd if="$APC" bs=1 skip=15 count=1 2>/dev/null | od -An -tu1 | tr -d ' ')
nb=$(( b ^ 0x01 ))
printf "\\$(printf '%03o' "$nb")" | dd of="$APC" bs=1 seek=15 count=1 conv=notrunc 2>/dev/null
ap_tamper_rc=0
"$BIN" append --list "$APC" >"$WORK/append-tampered.log" 2>&1 || ap_tamper_rc=$?
"$BIN" append "$APC" --extract --index 1 -o "$WORK/ap-tampered.out" >"$WORK/ap-tampered-extract.log" 2>&1
ap_tamper_out=absent
[[ -e "$WORK/ap-tampered.out" ]] && ap_tamper_out=present
# Truncated chain: cut 100 bytes off the tail of a fresh two-record chain.
APC2="$WORK/carrier2.bin"
printf '0123456789' >"$APC2"
printf 'first-payload!!' >"$WORK/ap-f1"
printf 'second-payload!' >"$WORK/ap-f2"
"$BIN" append "$APC2" "$WORK/ap-f1" >/dev/null 2>&1
"$BIN" append "$APC2" "$WORK/ap-f2" >/dev/null 2>&1
sz=$(wc -c <"$APC2")
head -c $(( sz - 100 )) "$APC2" >"$WORK/carrier2-trunc.bin"
mv "$WORK/carrier2-trunc.bin" "$APC2"
cp "$APC2" "$WORK/ap-trunc-before"
printf 'more' >"$WORK/ap-more"
ap_trunc_rc=0
"$BIN" append "$APC2" "$WORK/ap-more" >"$WORK/append-trunc.log" 2>&1 || ap_trunc_rc=$?
ap_trunc_unchanged=no
cmp -s "$APC2" "$WORK/ap-trunc-before" && ap_trunc_unchanged=yes
if [[ $a_rc -eq 0 && $al_rc -eq 0 && "$ap_original_ok" == yes && "$ap_record_ok" == yes ]] &&
    grep -q 'status:  intact' "$WORK/append-list.log" &&
    [[ $ap_tamper_rc -ne 0 && "$ap_tamper_out" == absent ]] &&
    grep -q 'modified since' "$WORK/append-tampered.log" &&
    [[ $ap_trunc_rc -ne 0 && "$ap_trunc_unchanged" == yes ]] &&
    grep -q 'append chain is damaged' "$WORK/append-trunc.log"; then
    ok "15 append: 2 records listed+verified, original and record extract byte-exact; a tampered payload fails --list with no output; a truncated chain is refused with the target unchanged"
else
    bad "15 append: append_rc=$a_rc list_rc=$al_rc original=$ap_original_ok record=$ap_record_ok tamper_rc=$ap_tamper_rc tamper_out=$ap_tamper_out trunc_rc=$ap_trunc_rc unchanged=$ap_trunc_unchanged"
fi

# ----------------------------------------------------------- 16. decoy --------
DECOY="$WORK/decoys"
mkdir -p "$DECOY"
printf 'a secret that must not appear in any filler' >"$DECOY/real.enc"
"$BIN" decoy --root "$DECOY" --count 4 --min-size 1K --max-size 2K >"$WORK/decoy-dry.log" 2>&1
d_dry_rc=$?
d_dry_count=$(find "$DECOY" -maxdepth 1 -type f | wc -l)
d_caveat=no
d_caveat=no
# The caveat is printed on every run (stderr): obfuscation, not protection.
grep -qi 'obfuscation, not encryption' "$WORK/decoy-dry.log" && d_caveat=yes
"$BIN" decoy --root "$DECOY" --count 4 --min-size 1K --max-size 2K --yes >"$WORK/decoy-write.log" 2>&1
d_rc=$?
d_count=$(find "$DECOY" -maxdepth 1 -type f | wc -l)
DMAN="$WORK/decoys.decoy-manifest"
d_manifest=no
[[ -f "$DMAN" ]] && grep -q 'obfuscation only' "$DMAN" && d_manifest=yes
# A second write must refuse (the manifest exists) and add no file.
d_again_rc=0
"$BIN" decoy --root "$DECOY" --count 4 --min-size 1K --max-size 2K --yes >"$WORK/decoy-again.log" 2>&1 || d_again_rc=$?
d_again_count=$(find "$DECOY" -maxdepth 1 -type f | wc -l)
# The *filler* must not contain the target's content. (The target itself does, of
# course, so only the generated files are searched.)
d_secret=clean
if find "$DECOY" -maxdepth 1 -type f ! -name real.enc -print0 |
    xargs -0 -r grep -ql 'a secret that must not appear'; then
    d_secret=leaked
fi
"$BIN" decoy --remove "$DMAN" >"$WORK/decoy-remove.log" 2>&1
d_rm_rc=$?
d_after=$(find "$DECOY" -maxdepth 1 -type f | wc -l)
if [[ $d_dry_rc -eq 0 && $d_dry_count -eq 1 && "$d_caveat" == yes && $d_rc -eq 0 && $d_count -eq 5 ]] &&
    [[ "$d_manifest" == yes && $d_again_rc -ne 0 && $d_again_count -eq 5 && "$d_secret" == clean ]] &&
    [[ $d_rm_rc -eq 0 && $d_after -eq 1 ]]; then
    ok "16 decoy: dry run wrote nothing; --yes wrote 4 fillers + manifest; a re-run refused and added nothing; no seed material in the filler; --remove deleted exactly the set"
else
    bad "16 decoy: dry_rc=$d_dry_rc dry_count=$d_dry_count caveat=$d_caveat write_rc=$d_rc count=$d_count manifest=$d_manifest again_rc=$d_again_rc again_count=$d_again_count secret=$d_secret rm_rc=$d_rm_rc after=$d_after"
fi

# --------------------------------------------------------------- 17. pgp -----
# The manual PGP paste tool: encrypt pasted text to an armored public key and
# back, byte-exact; a wrong secret key exits 2 with no output; a corrupted CRC24
# footer is refused (exit 1) naming the checksum; an unsupported-algorithm
# recipient is refused with nothing written. Test keys only, committed gpg
# 2.4.7 fixtures, and no network call at any point.
PGPFIX="$ROOT/crates/ffimzo-pgp/tests/fixtures"
PGPPT="$WORK/pgp-plain.txt"
PGPMSG="$WORK/pgp-msg.asc"
PGPOUT="$WORK/pgp-out.txt"
printf 'ffimzo pgp acceptance\r\nsecond line, LF\n' >"$PGPPT"
pgp_enc_rc=0
"$BIN" pgp encrypt --to-key "$PGPFIX/recipient.pub.asc" --input "$PGPPT" --output "$PGPMSG" \
    >"$WORK/pgp-enc.log" 2>&1 || pgp_enc_rc=$?
pgp_dec_rc=0
"$BIN" pgp decrypt --key "$PGPFIX/recipient.sec.asc" --input "$PGPMSG" --output "$PGPOUT" \
    >"$WORK/pgp-dec.log" 2>&1 || pgp_dec_rc=$?
pgp_roundtrip=no
[[ -f "$PGPOUT" ]] && cmp -s "$PGPPT" "$PGPOUT" && pgp_roundtrip=yes
# A wrong secret key: exit 2, and no plaintext file produced.
PGPWRONG="$WORK/pgp-wrong.out"
pgp_wrong_rc=0
"$BIN" pgp decrypt --key "$PGPFIX/other.sec.asc" --input "$PGPMSG" --output "$PGPWRONG" \
    >"$WORK/pgp-wrong.log" 2>&1 || pgp_wrong_rc=$?
# A corrupted CRC24 footer: rejected before any parsing, naming the checksum.
PGPBAD="$WORK/pgp-bad.asc"
"${PYTHON:-python3}" - "$PGPMSG" "$PGPBAD" <<'PY'
import sys
d = bytearray(open(sys.argv[1], "rb").read())
i = d.rfind(b"=")
d[i + 4] = ord("A") if d[i + 4] != ord("A") else ord("B")
open(sys.argv[2], "wb").write(bytes(d))
PY
pgp_bad_rc=0
"$BIN" pgp decrypt --key "$PGPFIX/recipient.sec.asc" --input "$PGPBAD" \
    >"$WORK/pgp-bad.log" 2>&1 || pgp_bad_rc=$?
# An unsupported-algorithm recipient: refused, exit 1, nothing written.
PGPBP="$WORK/pgp-brainpool.asc"
pgp_bp_rc=0
"$BIN" pgp encrypt --to-key "$PGPFIX/unsupported-brainpool.pub.asc" --input "$PGPPT" \
    --output "$PGPBP" >"$WORK/pgp-bp.log" 2>&1 || pgp_bp_rc=$?
if [[ $pgp_enc_rc -eq 0 && $pgp_dec_rc -eq 0 && "$pgp_roundtrip" == yes ]] &&
    [[ $pgp_wrong_rc -eq 2 && ! -e "$PGPWRONG" ]] &&
    [[ $pgp_bad_rc -eq 1 ]] && grep -q 'CRC24 footer' "$WORK/pgp-bad.log" &&
    [[ $pgp_bp_rc -eq 1 && ! -e "$PGPBP" ]]; then
    ok "17 pgp: encrypt/decrypt round-trips byte-exact; a wrong key exits 2 with no output; a corrupted CRC24 footer is refused (exit 1); an unsupported-algorithm recipient is refused with nothing written"
else
    bad "17 pgp: enc_rc=$pgp_enc_rc dec_rc=$pgp_dec_rc roundtrip=$pgp_roundtrip wrong_rc=$pgp_wrong_rc wrong_out=$([[ -e "$PGPWRONG" ]] && echo present || echo absent) bad_rc=$pgp_bad_rc bp_rc=$pgp_bp_rc bp_out=$([[ -e "$PGPBP" ]] && echo present || echo absent)"
fi

echo "checks: $PASS passed, $FAIL failed"
if [[ $FAIL -eq 0 ]]; then
    echo "ACCEPTANCE PASS"
    exit 0
fi
echo "ACCEPTANCE FAIL"
exit 1
