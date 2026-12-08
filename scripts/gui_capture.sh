#!/usr/bin/env bash
#
# scripts/gui_capture.sh — launch the ffimzo desktop GUI on the live Wayland
# session and screenshot it with `grim`. Produces docs/evidence/gui/*.png.
#
# This is the reproducible form of the evidence in docs/evidence/gui/README.md.
# It runs the *real* binary on the *real* compositor; it does not fake any
# rendering or any core operation. The `--pane`, `--theme`, `--autostart` and
# `--password-file` flags are the GUI's own launch options (see
# crates/ffimzo-gui/src/main.rs): they pre-select the initial pane/theme, start a
# *real* operation on launch so the screenshot catches it in flight or shows its
# real result, and (for the wrong-password shot) supply a real password from a
# file — never from the command line.
#
# Wrong-surface guard (review finding F6): each grab is captured as a PPM, then
# `scripts/gui_shot_check.py` must confirm the frame is the app's own surface (the
# whole-output modal colour is the egui panel grey for the shot's theme, at least
# 80% coverage, with the bottom-right pixel also that grey) before the frame is
# written to the repo. If the window has not mapped yet (the observed race), the
# grab is retried; if it never passes, the shot FAILS loudly and nothing is
# published. This is a host-calibrated pixel heuristic, not authentication of
# arbitrary windows; review the resulting images before committing them.
#
# Environment:
#   FFIMZO_GUI_BIN   GUI binary (default: target/debug/ffimzo-gui)
#   FFIMZO_BIN       CLI binary (default: target/debug/ffimzo) — used only to
#                    build a real container for the wrong-password error shot
#   (the pre-rename OMZIFF_GUI_BIN / OMZIFF_BIN names are still accepted, WO32b)
#   OUT              output directory (default: docs/evidence/gui)
#   SHOTS            optional space-separated allowlist of shot names to capture
#                    (default: all of them); use it to refresh a subset
#   WAYLAND_DISPLAY  default wayland-0
#   XDG_RUNTIME_DIR  default /run/user/1000
#   PYTHON           interpreter for the surface check (default: python3; stdlib only)
#   BIG_FILE         a large regular file to hash for the progress shots
#   WAIT             seconds to wait for the window before the first grim (3.5)
#   PROGRESS_WAIT    extra seconds before the mid-operation grim (2)
#   OP_WAIT          extra seconds before the completed-operation/error grim (6)
#   MAX_TRIES        grab attempts per shot before failing (12, ~0.5 s apart)
#
# Usage: scripts/gui_capture.sh
# Exit status: 0 if every requested screenshot passed the surface check, 1 otherwise.

set -uo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
BIN="${FFIMZO_GUI_BIN:-${OMZIFF_GUI_BIN:-$ROOT/target/debug/ffimzo-gui}}"
CLI="${FFIMZO_BIN:-${OMZIFF_BIN:-$ROOT/target/debug/ffimzo}}"
OUT="${OUT:-$ROOT/docs/evidence/gui}"
export WAYLAND_DISPLAY="${WAYLAND_DISPLAY:-wayland-0}"
export XDG_RUNTIME_DIR="${XDG_RUNTIME_DIR:-/run/user/1000}"
PYTHON="${PYTHON:-python3}"
CHECK="$ROOT/scripts/gui_shot_check.py"
BIG_FILE="${BIG_FILE:-/usr/lib/firefox/libxul.so}"
WAIT="${WAIT:-3.5}"
PROGRESS_WAIT="${PROGRESS_WAIT:-2}"
OP_WAIT="${OP_WAIT:-6}"
MAX_TRIES="${MAX_TRIES:-12}"
SHOTS="${SHOTS:-}"
KNOWN_SHOTS="dark_encrypt dark_decrypt dark_genpass dark_shredder dark_settings dark_splitmerge dark_utilities light_encrypt light_genpass light_settings light_splitmerge light_utilities dark_hash_progress light_hash_progress light_settings_recent dark_decrypt_error light_decrypt_error"
for requested in $SHOTS; do
    if [[ " $KNOWN_SHOTS " != *" $requested "* ]]; then
        echo "FATAL: unknown shot: $requested" >&2
        exit 2
    fi
done
mkdir -p "$ROOT/target/gui-capture"
TMP="$(mktemp -d "$ROOT/target/gui-capture/run.XXXXXX")"
PID=""
cleanup() {
    if [[ -n "$PID" ]]; then kill "$PID" 2>/dev/null; wait "$PID" 2>/dev/null; fi
    rm -rf "$TMP"
}
trap cleanup EXIT

if [[ ! -x "$BIN" ]]; then
    echo "FATAL: GUI binary not executable: $BIN" >&2
    exit 2
fi
command -v grim >/dev/null || { echo "FATAL: grim not installed" >&2; exit 2; }
command -v "$PYTHON" >/dev/null || { echo "FATAL: python3 not on PATH" >&2; exit 2; }
[[ -f "$CHECK" ]] || { echo "FATAL: surface checker missing: $CHECK" >&2; exit 2; }
mkdir -p "$OUT"

# A real container whose password the GUI will *not* know, so the decrypt-error
# shot shows a genuine authentication failure (not a mock, and not the empty
# password the GUI now refuses). Fast KDF parameters keep the debug-build run
# quick; the container format is the production one.
EV="$TMP/evidence"
mkdir -p "$EV/containers"
umask 077
head -c 4096 /dev/urandom > "$EV/src.bin"
printf 'correct horse battery staple\n' > "$EV/pw.txt"
printf 'definitely-not-the-password\n' > "$EV/wrong.txt"
if [[ -x "$CLI" ]]; then
    if "$CLI" encrypt --cipher aes256gcm --argon2-memory-kib 64 --argon2-iterations 1 \
        --argon2-parallelism 1 --password-file "$EV/pw.txt" \
        "$EV/src.bin" -o "$EV/containers/c.ffimzo" >/dev/null 2>&1; then
        echo "# built a real container at $EV/containers/c.ffimzo (password in $EV/pw.txt)"
    else
        echo "FATAL: could not build the container for the error shot" >&2
        exit 2
    fi
else
    echo "FATAL: CLI binary not executable: $CLI" >&2
    exit 2
fi
printf 'small evidence file\n' > "$EV/small.txt"

FAIL=0
PID=""

# grab_verified <name> <theme> : grab, verify the surface, write the PNG.
# Retries while the GUI is alive (the window may not have mapped yet); fails
# loudly, writing nothing, if the surface never verifies.
grab_verified() {
    local name="$1" theme="$2" tries=0
    local ppm="$TMP/$name.ppm" png="$OUT/$name.png"
    local result line
    while :; do
        if ! kill -0 "$PID" 2>/dev/null; then
            echo "FAIL $name (GUI exited early; see $ROOT/target/gui-capture/$name.log)"
            return 1
        fi
        if grim -t ppm "$ppm" 2>"$TMP/$name.grim.err"; then
            result=$("$PYTHON" "$CHECK" check "$ppm" "$theme" 2>&1)
            if [[ $? -eq 0 ]]; then
                if ! "$PYTHON" "$CHECK" to-png "$ppm" "$TMP/$name.png" >/dev/null; then
                    echo "FAIL $name (PNG conversion failed)" >&2
                    return 1
                fi
                if ! mv "$TMP/$name.png" "$png"; then
                    echo "FAIL $name (PNG publication failed)" >&2
                    return 1
                fi
                echo "PASS $name -> $png"
                echo "     $result"
                return 0
            fi
            line="$result"
        else
            line="grim failed: $(cat "$TMP/$name.grim.err")"
        fi
        tries=$((tries + 1))
        if (( tries >= MAX_TRIES )); then
            echo "FAIL $name: the grab is not the ffimzo window after $tries attempts" >&2
            echo "     last: $line" >&2
            echo "     (refusing to publish a screenshot of the wrong surface)" >&2
            return 1
        fi
        sleep 0.5
    done
}

# shot <name> <theme> <extra-sleep> <args...>
shot() {
    local name="$1"; shift
    local theme="$1"; shift
    local extra="$1"; shift
    if [[ -n "$SHOTS" && " $SHOTS " != *" $name "* ]]; then
        echo "# skipping $name (not in SHOTS)"
        return 0
    fi
    echo "# launching GUI for $name ($*)"
    "$BIN" "$@" >"$ROOT/target/gui-capture/$name.log" 2>&1 &
    PID=$!
    sleep "$WAIT"          # let the window map + first frame render
    sleep "$extra"
    if ! grab_verified "$name" "$theme"; then
        FAIL=1
    fi
    kill "$PID" 2>/dev/null
    wait "$PID" 2>/dev/null
    PID=""
    sleep 0.4
}

shot dark_encrypt        dark  0  --pane encrypt  --theme dark
shot dark_decrypt        dark  0  --pane decrypt  --theme dark
shot dark_genpass        dark  0  --pane password --theme dark  --autostart "genpass:"
shot dark_shredder       dark  0  --pane shredder --theme dark
shot dark_settings       dark  0  --pane settings --theme dark
shot dark_splitmerge     dark  0  --pane splitmerge --theme dark
# The WO24 Utilities pane (append records + decoy filler), both themes.
shot dark_utilities      dark  0  --pane utilities --theme dark
shot light_encrypt       light 0  --pane encrypt  --theme light
shot light_genpass       light 0  --pane password --theme light --autostart "genpass:"
shot light_settings      light 0  --pane settings --theme light
shot light_splitmerge    light 0  --pane splitmerge --theme light
shot light_utilities     light 0  --pane utilities --theme light
# Mid-operation: a real hash, caught while the progress bar is moving.
shot dark_hash_progress  dark  "$PROGRESS_WAIT"  --pane hash --theme dark  --autostart "hash:$BIG_FILE"
shot light_hash_progress light "$PROGRESS_WAIT"  --pane hash --theme light --autostart "hash:$BIG_FILE"
# A real completed operation (success) landing in the recent-operations list.
shot light_settings_recent light "$OP_WAIT" --pane settings --theme light --autostart "hash:$EV/small.txt"
# A real authentication failure, and its real error text (a real wrong password
# from a file; the GUI now refuses an empty password, as the CLI does).
if [[ -f "$EV/containers/c.ffimzo" ]]; then
    shot dark_decrypt_error  dark  "$OP_WAIT" --pane decrypt --theme dark  --password-file "$EV/wrong.txt" --autostart "decrypt:$EV/containers/c.ffimzo"
    shot light_decrypt_error light "$OP_WAIT" --pane decrypt --theme light --password-file "$EV/wrong.txt" --autostart "decrypt:$EV/containers/c.ffimzo"
fi

echo
if [[ "$FAIL" == 0 ]]; then echo "CAPTURE PASS (every grab verified as the ffimzo surface)"; else echo "CAPTURE FAIL"; fi
exit "$FAIL"
