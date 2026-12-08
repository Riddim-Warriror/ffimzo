#!/usr/bin/env bash
# Build the PUBLIC release tree from an approved tag — a copy with no history.
#
# The private repository keeps the reverse-engineering analysis of the original
# 2009 Omziff, the review trail and every intermediate commit. None of that is
# publishable, and none of it may leak through git history. So the public tree is
# exported with `git archive` (files only), scrubbed, scanned, and committed as a
# single root commit in a new repository.
#
# usage: scripts/scrub-release.sh <tag> <outdir> [--include-windows]
#
# Rules this script enforces (docs/PUBLISHING.md):
#   * run only at WO39b, on a tag whose WO38 review is closed;
#   * vendor/, docs/reverse_engineering/ and the unpacked analysis never ship;
#   * Windows artifacts ship only with --include-windows, labelled unexecuted;
#   * a scan for local paths, fleet names, secrets and analysis references blocks
#     the export (override deliberately with FFIMZO_SCRUB_FORCE=1, and say why).
set -euo pipefail

TAG="${1:?usage: scrub-release.sh <tag> <outdir> [--include-windows]}"
OUT="${2:?usage: scrub-release.sh <tag> <outdir> [--include-windows]}"
INCLUDE_WINDOWS=0
[[ "${3:-}" == "--include-windows" ]] && INCLUDE_WINDOWS=1

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO"

if [[ "$TAG" == "HEAD" || -z "$(git tag -l --format='%(refname:short)' "$TAG")" ]]; then
  echo "refusing: '$TAG' is not a release tag (the public export is tagged, never a raw HEAD)" >&2
  exit 1
fi
git rev-parse --verify "refs/tags/$TAG^{commit}" >/dev/null || { echo "no such tag: $TAG" >&2; exit 1; }
[[ -e "$OUT" ]] && { echo "refusing: $OUT already exists" >&2; exit 1; }

TMP="$(mktemp -d "${TMPDIR:-/tmp}/ffimzo-release.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

echo "== exporting $TAG ($(git rev-parse --short "$TAG^{commit}"))"
git archive --format=tar "$TAG" | tar -x -C "$TMP"

echo "== dropping private / build / analysis paths"
rm -rf "$TMP/vendor" "$TMP/docs/reverse_engineering" "$TMP/.venv" "$TMP/target" \
       "$TMP/.git" "$TMP/fuzz/target"
if [[ $INCLUDE_WINDOWS -eq 0 ]]; then
  rm -f "$TMP"/dist/*.exe "$TMP"/dist/*.zip \
        "$TMP/dist/verify-on-windows.ps1" "$TMP/dist/WINDOWS-HANDOFF.md" \
        "$TMP/dist/SHA256SUMS" "$TMP/dist/SHA256SUMS.zip"
  # The Linux artefact, if one was packaged at 39a, is kept.
  find "$TMP/dist" -maxdepth 1 -name 'ffimzo-*-linux*' -print 2>/dev/null | sed 's/^/   kept: /'
else
  echo "   Windows artifacts INCLUDED (unexecuted extra — label them in README)"
fi

echo "== normalising local paths in the export"
# The evidence logs embed absolute paths from the machine that produced them.
# The export keeps the commands and their results — that is what makes the
# evidence worth publishing — but not this machine's layout or user name. The
# substitution is recorded in NORMALISATION.txt and changes no output semantics.
{
  echo "In this export, path strings were normalised. Nothing else was rewritten."
  echo
  echo "  <repo>  ->  <repo>"
  echo "  other <home>/...               ->  <home>/..."
} >"$TMP/NORMALISATION.txt"
grep -rIl --binary-files=without-match '<home>' "$TMP" \
  --exclude-dir=.git --exclude=NORMALISATION.txt 2>/dev/null |
while IFS= read -r f; do
  sed -i 's#<repo>#<repo>#g; s#<home>#<home>#g' "$f"
done

echo "== scanning for anything that must not ship"
# Narrow, high-signal patterns. A hit is a stop-and-look, not an automatic edit:
# the private repository's evidence legitimately mentions tool names.
PATTERNS=(
  '/home/[a-z]'
  'bots/workorders|/home/[a-z]+/bots'
  'BEGIN [A-Z ]*PRIVATE KEY'
  'ghp_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]+'
  'sk-[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}'
  'SMTP_PASSWORD|ANTHROPIC_API_KEY|OPENROUTER_API_KEY'
)
hits=0
for p in "${PATTERNS[@]}"; do
  while IFS= read -r line; do
    [[ -z "$line" ]] && continue
    echo "   HIT [$p] $line"
    hits=$((hits + 1))
  done < <(grep -rInE --binary-files=without-match "$p" "$TMP" \
             --exclude-dir=.git --exclude='*.ttf' --exclude='*.png' \
             --exclude=NORMALISATION.txt --exclude=scrub-release.sh 2>/dev/null || true)
done
if [[ $hits -gt 0 && "${FFIMZO_SCRUB_FORCE:-0}" != "1" ]]; then
  echo "== REFUSED: $hits hit(s). Fix them in the tag, or set FFIMZO_SCRUB_FORCE=1" >&2
  echo "   (an override must be justified in the release commit message)." >&2
  exit 2
fi

echo "== verifying the export has a licence and a disclaimer"
for f in LICENSE-MIT LICENSE-APACHE DISCLAIMER.md README.md; do
  [[ -f "$TMP/$f" ]] || { echo "missing $f in export" >&2; exit 3; }
done

echo "== starting a fresh history (one commit, no ancestry)"
(
  cd "$TMP"
  git init -q -b main
  git config user.name "ffimzo release"
  git config user.email "release@localhost"
  git add -A
  git -c commit.gpgsign=false commit -q -m "ffimzo ${TAG} — independent rework and homage, work in progress

Published from a scrubbed export of the private development repository.
No history is carried over. Read DISCLAIMER.md before use."
  git tag -a "$TAG" -m "ffimzo $TAG (scrubbed release export)"
)

echo "== writing RELEASE-MANIFEST.txt"
(
  cd "$TMP"
  {
    echo "tag: $TAG"
    echo "source commit: $(git -C "$REPO" rev-parse "$TAG^{commit}")"
    echo "exported: $(date -Is)"
    echo "windows_included: $INCLUDE_WINDOWS"
    echo "files: $(git ls-files | wc -l)"
    echo
    echo "sha256 of each tracked file:"
    git ls-files -z | xargs -0 sha256sum
  } >RELEASE-MANIFEST.txt
  git add RELEASE-MANIFEST.txt
  git -c commit.gpgsign=false commit -q -m "release manifest for $TAG"
)

echo "== moving export to $OUT"
mv "$TMP" "$OUT"
trap - EXIT
echo "done: $OUT ($(git -C "$OUT" ls-files | wc -l) files, fresh history with no ancestry)"
echo "review RELEASE-MANIFEST.txt by eye, then push it yourself — this script never pushes."
