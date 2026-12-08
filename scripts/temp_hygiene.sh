#!/usr/bin/env bash
#
# scripts/temp_hygiene.sh — the temp-hygiene scan used by the acceptance run.
#
# It recognises BOTH the current temp prefixes (`.ffimzo-tmp-` / `.ffimzo-new-`)
# and the pre-rename ones (`.omziff-tmp-` / `.omziff-new-`, WO32b), plus the
# `randbytes` temp infixes (`.<name>.ffimzo-rand-` / `.<name>.omziff-rand-`).
#
# Why both: the product was renamed omziff -> ffimzo (WO32b). A scan that only
# knew the new prefixes would go vacuous the moment the code stopped writing
# them, and a scan that only knew the old ones would miss current leftovers. The
# scanner is deliberately prefix-complete and is exercised by
# `scripts/temp_hygiene_selftest.sh`, which plants a left-over and requires the
# scan to FAIL — a check that cannot fail is not a check.
#
# Sourced: provides `temp_hygiene_scan <dir>` (prints leftovers; non-zero if any).
# Run:     bash scripts/temp_hygiene.sh <dir>

temp_hygiene_scan() {
    local dir="$1"
    find "$dir" -maxdepth 1 \( \
        -name '.tmp*' \
        -o -name '.ffimzo-tmp-*' -o -name '.omziff-tmp-*' \
        -o -name '.ffimzo-new-*' -o -name '.omziff-new-*' \
        -o -name '*.ffimzo-rand-*' -o -name '*.omziff-rand-*' \
    \) -print
}

if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
    if [[ $# -ne 1 ]]; then
        echo "usage: $0 <dir>" >&2
        exit 2
    fi
    leftovers="$(temp_hygiene_scan "$1")"
    if [[ -n "$leftovers" ]]; then
        printf 'LEFTOVERS:\n%s\n' "$leftovers"
        exit 1
    fi
    echo "clean"
    exit 0
fi
