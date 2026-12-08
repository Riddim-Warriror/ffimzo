# Append record format — `oapx` v1 (normative)

Status: implemented in `crates/ffimzo-files/src/append.rs`, exposed as
`ffimzo append`, and wired into the desktop GUI's **Utilities** pane.
This document is normative for the bytes; the module doc comments repeat the same
rules for a reader who is inside the code.

## 0. This is **our own** format, not Omziff's appending feature

The legacy application had an append feature (`TabUtils`: `JvFilenameEdit1/2`,
`Button3 '&Go!'`, label "File Append"; readme wording "append the contents of one
file to the end of another") — see
[07_formats_and_features.md](../reverse_engineering/07_formats_and_features.md) §4
and the raw evidence `evidence/64_dfm_main_form.txt`, `evidence/63_feature_strings.txt`
(`'<p><b>FILE APPEND:</b>'` at `0x51eb7f`, `'Append This File'` at `0x52013b`).
Nothing beyond that was recovered: whether the legacy feature wrote **any**
marker, separator, length or digest is `unknown — requires execution/Phase 4`
([feature_matrix.md](../feature_matrix.md), row "File appending").

Therefore:

* **No compatibility claim.** `ffimzo append` does not read, write or imitate the
  legacy layout, and it cannot: the legacy layout is not known. Its help text says
  so, the GUI pane says so, and this document says so.
* **Clean-room.** The only thing reused from the legacy evidence is the *measured
  fact that the feature existed and what it claimed to do* — a requirement, not
  code. No Omziff code, string or constant is reproduced;
  see [01_legal_and_clean_room.md](01_legal_and_clean_room.md).

## 1. Layout

A target with two appended files:

```
offset 0                                              file size
|----------------|------------|----------|------------|----------|
 [ original payload, base_len ] [payload 1][trailer 1][payload 2][trailer 2]
```

* The **original payload** occupies `[0, base_len)` and is byte-identical to the
  file before the first append. It is never moved or rewritten.
* Each append contributes exactly one **record**: `payload || trailer`.
* `TRAILER_LEN = 424` bytes, fixed, little-endian, no alignment padding.

`base_len` is recorded in every trailer as `chain_base`; a chain is a maximal
contiguous run of records whose `chain_base` and `chain_id` agree.

## 2. Trailer layout

| offset | size | field | meaning |
| ---: | ---: | --- | --- |
| 0 | 8 | `prev_len` | file length before this record; **must** equal the offset of this record's payload |
| 8 | 8 | `payload_len` | payload length in bytes |
| 16 | 32 | `payload_sha256` | SHA-256 over the payload bytes |
| 48 | 32 | `base_sha256` | SHA-256 over the original payload `[0, chain_base)` |
| 80 | 16 | `chain_id` | CSPRNG value, one per chain, set by the first append |
| 96 | 8 | `chain_base` | length of the original payload |
| 104 | 1 | `name_len` | 0..=255; 0 = unnamed |
| 105 | 255 | `name` | UTF-8 source file name (final path component), zero-padded |
| 360 | 32 | `record_sha256` | SHA-256 over bytes `[0, 360)` of this trailer |
| 392 | 32 | `magic` | ASCII `OMZIFFMOD-APPEND-TRAILER-v1` + five `0x00` |

`record_sha256` binds the metadata (lengths, digests, chain fields and name) to
itself: a single flipped bit anywhere in `[0, 360)` makes the trailer fail to
parse, including inside the name padding. A trailer is "recognised" only when its
magic and its `record_sha256` both match.

The name is **length-prefixed**, not delimited, so newlines, spaces and non-UTF-8
bytes in a file name cannot break the framing (the CLI/GUI display uses a lossy
conversion; the stored bytes are what the extractor sanitises).

## 3. Chain rules

For a chain of `n ≥ 1` records with `pidx(i)` = offset of record *i*'s payload and
`qidx(i) = pidx(i) + payload_len(i) + 424`:

1. `pidx(1) == chain_base` (the first record starts where the original payload ends).
2. For every `i > 1`: `pidx(i) == qidx(i-1)` (contiguous, no gaps).
3. Every trailer has the same `chain_id`, `chain_base` and `base_sha256`.
4. For an **intact** file: `qidx(n) == file size` (the chain ends exactly at EOF).

Reading walks backwards from EOF: the trailer ending at `file size` gives
`payload_len`, whose payload start must equal `prev_len`; that start is the end of
the previous trailer; repeat until `prev_len == chain_base`. Each step is strictly
decreasing, so the walk terminates; it is also capped at 1 000 000 records.

## 4. Integrity model — and its limits

Before an append is committed, and before any extracted byte is published:

* the chain is structurally intact (all four rules above), and
* every existing payload digest, and the original payload digest, match, and
* every trailer's own metadata digest matches.

**This is integrity, not authentication.** The digests are unkeyed SHA-256: they
detect truncation, corruption and accidental edits, and the self-digest makes a
*targeted* trailer edit non-silent — but an adversary who can rewrite the whole
file can recompute every digest. Anyone who can read the file can also read the
appended payloads trivially. Append records hide nothing; the legacy feature's
"useful for hiding encrypted, sensitive files at the end of other ones"
(`0x51eb97`) is a statement about a verbose directory listing, not about
confidentiality. Use `ffimzo encrypt` for confidentiality.

## 5. Failure taxonomy

| situation | reader behaviour | writer behaviour |
| --- | --- | --- |
| no trailer at EOF, no trace of the magic anywhere | `0` records, `base_len = file size`, state **intact** (see §6) | appends a first record, `chain_base = file size` |
| EOF trailer parses, chain links | walk + verify | verify, then extend |
| EOF bytes are the magic but the trailer fails its self-digest | state **damaged**: "ends with the magic but fails its own metadata digest" | refuse (`AppendDamagedTail`) |
| EOF trailer parses, chain breaks earlier | state **damaged**, with the specific rule that failed | refuse |
| no EOF trailer, but earlier complete records exist (a truncated tail) | state **damaged**, reports the surviving records and the offset where the chain stops | refuse |
| payload or original digest mismatch | state **digest mismatch**; `--list` exits 1; extraction refuses with no output | refuse (the existing chain cannot be verified) |
| named record does not exist | `AppendRecordOutOfRange` | — |
| target is a symlink, hard-linked, non-regular, or read-only | read-only inspection only | refuse (`AppendTargetUnsupported`) |
| target changed during the append (inode/size/mtime) | — | refuse (`AppendTargetChanged`), target untouched |

## 6. Known limitation: a truncation that removes every trailer

If a file is truncated so that **no trailer survives**, nothing of ours remains in
it. It is then indistinguishable from a file that never had records, and this
implementation reports it as append-free rather than inventing evidence. This is
pinned by a test
(`truncating_every_trailer_is_reported_as_a_plain_file_not_as_intact_records`) so
the behaviour is a documented property, not an accident. A truncation that leaves
at least one complete trailer *is* detected, and the surviving records are listed.

## 7. Atomicity

An append never modifies the target in place. It copies the old bytes (verifying
each existing digest while copying) plus the new records into an **anonymous**
temp file in the target's directory (`O_TMPFILE`, the same
[`tempout`](../../crates/ffimzo-files/src/tempout.rs) machinery the container writer
uses), sets the temp file's mode to the target's existing mode (or `0600` for a
new target), `fsync`s it, and only then gives it the target's name with
`linkat`/`rename`. Consequences, stated precisely:

* A crash, an I/O error or a cancellation (Ctrl-C in the GUI) leaves the target
  **byte-for-byte unchanged**.
* No partial record is ever published, and no stray temp name survives on the
  named-fallback path (the same `SIGINT`/`SIGTERM`/`SIGHUP` sweep the container
  writer relies on).
* The target is replaced, so hard links and symlinks are **refused** rather than
  silently broken (§5) — replacing an inode would leave the other name pointing at
  the old bytes.
* Cost is O(file size) per append, not O(appended bytes): the whole target is
  rewritten. That is the price of atomicity, and it is stated in the help text.

## 8. CLI surface

```text
ffimzo append <target> <file>...            # append one record per file
ffimzo append --list <target>               # inventory + verify (writes nothing)
ffimzo append <target> --extract --original -o OUT
ffimzo append <target> --extract --index N  -o OUT
ffimzo append <target> --extract --all      --out-dir DIR
```

`--list` hashes the whole file, so its cost is the file size; it prints per-record
offset, length, digest and verified/mismatch, plus the chain id and a status line.
`--extract --all` writes `original` and `NNN-<name>` into the directory, after
verifying every digest, and removes its own partial outputs if a later file fails.
Extraction never follows a recorded name out of the destination directory: the name
is reduced to its final path component and any `.`/`..`/empty result becomes
`record-NNN`.

## 9. Versioning

`oapx` v1 is identified by `MAGIC` and implied by `TRAILER_LEN`. Any change to the
field layout requires a new magic and a new trailer length: a v1 reader must fail
cleanly (trailer does not parse → §5) rather than mis-read a v2 record. No upgrade
path is claimed today; the format has never been published before this document.