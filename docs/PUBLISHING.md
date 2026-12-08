# Publishing policy

Two repositories, on purpose. The working repository is private; the public
release is a **scrubbed copy** with a fresh history.

## 1. Private working repository

Holds the complete record: the reverse-engineering analysis of the original 2009
program (`docs/reverse_engineering/`, `vendor/omziff/`), the review trail, the
bot-fleet evidence and every intermediate commit.

**It is never published, never mirrored, and never made public.** The analysis of
someone else's proprietary binary is kept as private research notes; it is not a
distributable artifact, and publishing it would create exposure the project does
not need.

## 2. Public release repository

Published at **WO39b only** — after WO38 has independently reviewed the packaged
release candidate and every finding is closed. Nothing is published earlier, and
the published bytes are never rebuilt afterwards.

Built by `scripts/scrub-release.sh`, which:

1. exports the approved tag's tree (never its history);
2. removes `vendor/`, `docs/reverse_engineering/`, `.venv/`, `target/`, and the
   cross-compiled Windows artifacts under `dist/` (Windows stays pinned and
   unexecuted; it ships only if the maintainer explicitly re-adds it as a
   labelled extra);
3. refuses to proceed if it finds absolute home paths, bot/fleet names,
   credentials, private keys, or any reference to the private analysis;
4. starts a fresh repository with one commit, so no RE material can be recovered
   from the object database;
5. records the export hash and the file inventory in `RELEASE-MANIFEST.txt`.

## 3. What the public repository states, in the README and DISCLAIMER.md

* independent rework and homage to the original Omziff, **work in progress**;
* no affiliation, no endorsement, no code or asset reuse, no format compatibility;
* data-loss and privacy notices, no-warranty and limitation-of-liability terms,
  assumption of risk, no support, no compliance claim;
* MIT OR Apache-2.0, with third-party and font notices.

## 4. Release checklist (WO39b)

- [ ] WO38 review closed with no open finding
- [ ] `cargo test --workspace`, fmt, clippy and the CLI acceptance script green on
      the tagged tree, evidence committed
- [ ] `dist/SHA256SUMS` regenerated for the packaged Linux artifact and verified
- [ ] `scripts/scrub-release.sh <tag>` run; its scan clean; `RELEASE-MANIFEST.txt`
      reviewed by eye
- [ ] fresh-history repo contains no `vendor/`, no `docs/reverse_engineering/`,
      no `dist/*.exe`, no `.venv`, no `target/`
- [ ] README + DISCLAIMER render correctly and name no local paths
- [ ] tag pushed, release notes point at DISCLAIMER.md and state "work in progress"

## 5. Afterwards

If a defect is found after publication, the fix lands in the private repository,
is reviewed, and is published as a **new** scrubbed export at a new tag. History
is never rewritten to insert material that was withheld.
