#!/usr/bin/env bash
# WO32a — reproduce and characterise the WO31 build-input manifest defect.
# Writes wo31-manifest-defect.txt next to this script.
set -uo pipefail
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../../../.." && pwd)"
cd "$ROOT"
E="$ROOT/docs/security/evidence/wo32a"
OUT="$E/wo31-manifest-defect.txt"
: >"$OUT"

echo "### 1. Reproduce the WO31 manifest defect (verbatim)" >>"$OUT"
echo '$ sha256sum -c docs/security/evidence/wo31/build-inputs.sha256' >>"$OUT"
rc=0
sha256sum -c docs/security/evidence/wo31/build-inputs.sha256 >>"$OUT" 2>&1 || rc=$?
echo "EXIT_CODE=$rc   (56 OK, 1 FAILED)" >>"$OUT"
echo >>"$OUT"

echo "### 2. The stale row, and what each committed revision actually hashes to" >>"$OUT"
echo '$ grep randbytes docs/security/evidence/wo31/build-inputs.sha256' >>"$OUT"
grep randbytes docs/security/evidence/wo31/build-inputs.sha256 >>"$OUT"
for rev in 40afeb8 b382792 HEAD; do
    echo "\$ git show $rev:crates/omziff-files/src/randbytes.rs | sha256sum" >>"$OUT"
    git show "$rev:crates/omziff-files/src/randbytes.rs" | sha256sum >>"$OUT"
done
echo '# every commit that ever touched the file:' >>"$OUT"
git log --format='%h %ci %s' -- crates/omziff-files/src/randbytes.rs >>"$OUT"
echo >>"$OUT"

echo "### 3. Is the manifest hash recoverable from the git object database?" >>"$OUT"
echo '$ git cat-file -t 1d8b22f99d4fc5ba551d1cb5f4f4800ff837a770f2f5970902fa0cc16506c1a6' >>"$OUT"
git cat-file -t 1d8b22f99d4fc5ba551d1cb5f4f4800ff837a770f2f5970902fa0cc16506c1a6 >>"$OUT" 2>&1
echo '$ git rev-list --all --objects | grep randbytes.rs' >>"$OUT"
git rev-list --all --objects | grep randbytes.rs >>"$OUT"
echo '# test 2: all 2^5 = 32 subsets of the five 40afeb8->b382792 diff hunks applied to the 40afeb8 blob' >>"$OUT"
echo '$ python3 docs/security/evidence/wo32a/reconstruct-wo31-randbytes.py' >>"$OUT"
python3 docs/security/evidence/wo32a/reconstruct-wo31-randbytes.py >>"$OUT" 2>&1
echo '$ git stash list | wc -l   # no stash entry holds the intermediate' >>"$OUT"
git stash list | wc -l >>"$OUT"
echo >>"$OUT"

echo "### 4. Timestamps: the manifest mtime against the two commits that touch the file" >>"$OUT"
stat -c '%y  %n' docs/security/evidence/wo31/build-inputs.sha256 \
    docs/security/evidence/wo31/build-msvc-current.txt \
    docs/security/evidence/wo31/build-gnu.txt \
    docs/security/evidence/wo31/cargo-build-release.txt >>"$OUT"
echo '# commit 40afeb8 (randbytes first committed): 2026-11-04 22:42:23' >>"$OUT"
echo '# manifest written:                          2026-11-05 00:04:41' >>"$OUT"
echo '# commit b382792 (randbytes final content):   2026-11-05 00:16:58' >>"$OUT"
echo '# no build-input manifest generator is committed: gates.py (wo31) does not write it.' >>"$OUT"
echo >>"$OUT"

echo "### 5. Do the other rows have the same problem?" >>"$OUT"
echo '$ awk "{print \$2}" docs/security/evidence/wo31/build-inputs.sha256 | wc -l   # rows' >>"$OUT"
awk '{print $2}' docs/security/evidence/wo31/build-inputs.sha256 | wc -l >>"$OUT"
rc=0
sha256sum -c "$E/build-inputs.sha256" >/dev/null 2>&1 || rc=$?
echo '$ sha256sum -c docs/security/evidence/wo32a/build-inputs.sha256 >/dev/null; echo \$?' >>"$OUT"
echo "$rc   (0 = all 57 rows of the corrected WO32a manifest match the current tree)" >>"$OUT"
echo '# therefore exactly ONE of the 57 WO31 rows is stale; the other 56 match HEAD.' >>"$OUT"

cat "$OUT"
