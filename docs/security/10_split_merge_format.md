# `omsf` v1 — the ffimzo split / merge format

Normative description of the `ffimzo split` / `ffimzo merge` format (module
`crates/ffimzo-files/src/split.rs`). Reference implementation: this repository.
Introducing format version: `omsf` **v1** (the marker line names it explicitly).

## 0. This is our own format — it is **not** Omziff's `.oss`/`.omf`

`omsf` is a **clean-room, ffimzo format**. It is deliberately *not*
compatible with the recovered legacy `.oss` / `.omf` split format, and no
interoperability claim is made in either direction. The legacy formats remain
only partially recovered (`docs/reverse_engineering/07_formats_and_features.md`,
`docs/feature_matrix.md`) and Phase 4 (legacy decryption) is still **blocked** — see
`TASKS.md` and `docs/security/01_legal_and_clean_room.md`.

**What, if anything, was reused from the recovered `.omf` structure?**
Nothing of its bytes, strings or layout. The clean-room boundary
(`docs/security/01_legal_and_clean_room.md`) permits *measured behaviour/format
facts*. The only such fact that informed this design is the general observation,
recorded in `docs/reverse_engineering/07_formats_and_features.md` §1, that the
legacy splitter used a plain-text **manifest naming the parts** alongside
numbered part files — an ordinary and obvious design. This format's marker string
(`omziff-modern split manifest v1`), extension (`.omsf`), part-name scheme,
field set, and its entire hashing/integrity layer are **new and unrelated** to
`Omziff Main File` / `.oss` / `.omf`. No legacy code, string-as-copy, DFM layout
or asset is carried over.

## 1. What a split produces

For an input `photo.raw` (an arbitrary regular file), `ffimzo split photo.raw`
writes:

* `photo.raw.omsf` — the **manifest** (a plain-text file);
* `photo.raw.omsf.part001`, `.part002`, … — the **parts**, one per `part-size`
  slice of the input, in order.

Part indices are **1-based** and zero-padded to at least three digits (the width
grows with the part count, so `.part1000` is used beyond 999 parts).

The manifest path defaults to `<input>.omsf` and may be set with `-o`; the parts
always live beside the manifest and are named `<manifest-file-name>.partNNN`.

## 2. Manifest layout

The manifest is ASCII text, one record per line, fields separated by a single
space, terminated by `\n`. `str::lines()` semantics apply (a trailing `\r` from a
`\r\n` file is tolerated).

```text
omziff-modern split manifest v1
name <escaped-name>
size <u64>
part-size <u64>
part-count <u64>
whole-sha256 <64 lowercase hex>
part <index> <length> <64 lowercase hex>
part <index> <length> <64 lowercase hex>
...
```

* The first line is the marker and must match exactly.
* `name` is the original file name, with `%`→`%25`, LF→`%0A` and CR→`%0D`
  percent-escaped so a name containing a newline cannot break the line format.
  All other bytes (spaces, non-ASCII) are kept verbatim.
* `size` is the total length of the original file.
* `part-size` is the configured slice size.
* `part-count` is the number of part records (which equals the number of part
  lines).
* `whole-sha256` is SHA-256 over the **entire original file** (not over the
  concatenation of part digests).
* Each `part` line gives the 1-based index, that part's **exact byte length** and
  the SHA-256 of that part's bytes.

Field order is fixed, but the parser accepts the top-level fields in any order
and requires **exactly** `part-count` part records. Any unknown field, blank
line, bad hex digest, or malformed number is a hard error.

## 3. Integrity checks (all run **before** the output is named)

`ffimzo merge` refuses to publish anything until **all** of the following hold;
any failure means **no output file is created** (writes go to the same anonymous
temp file the container layer uses, and it is named only after the final check):

1. **Manifest structural consistency.** `part-count` equals the count implied by
   `size` and `part-size`; the part lines are in index order `1..=part-count`;
   every non-final part length equals `part-size` and the final part length is
   the remainder; the lengths sum to `size`. A manifest whose `size`, `part-size`
   or `part-count` was edited fails *here*.
2. **Part set completeness.** Every index `1..=part-count` must have exactly one
   part file. A **missing** part (`SplitMissingPart`), an **extra** part with an
   index outside `1..=part-count` including `0` (`SplitExtraPart`), and a
   **duplicate** index — two names that both parse to it, e.g. `.part1` and
   `.part001` (`SplitDuplicatePart`) — are each a distinct, named error.
3. **Per-part verification.** Each part's bytes are hashed while being copied and
   compared to the manifest's `part` line: a **tampered** or **reordered** part
   (its content no longer belongs to that index) fails with the index and path
   named (`SplitPartHashMismatch`), and a length disagreement fails with both
   lengths named (`SplitPartLengthMismatch`).
4. **Whole-file verification.** The SHA-256 of the reassembled bytes is compared
   to `whole-sha256`; a mismatch fails (`SplitWholeHashMismatch`).

The whole-file hash binds the *order and the choice* of parts as well as their
content: a part that verifies individually is still placed only at the index the
manifest names, and the concatenation must reproduce the recorded whole-file
digest.

## 4. Atomicity and failure behaviour

* Each output file (every part and the manifest) is written to a temp file and
  given its name only on success, reusing the container layer's
  [`tempout`](../../crates/ffimzo-files/src/tempout.rs) placement (an unnamed
  `O_TMPFILE` inode on Linux where supported). The **manifest is written last**,
  so an interrupted split leaves parts but no manifest — and no merge can proceed
  without a manifest. A failed split removes the parts it created.
* An existing manifest or part file refuses to be overwritten unless `--force`
  (or `SplitOptions { force: true }`) is given.
* A `part-size` below **64 bytes** (`MIN_PART_SIZE`) is refused: a smaller part
  makes the manifest's per-part overhead (a line with a 64-hex-digit digest)
  exceed the payload.

## 5. What this format does **not** do

* **Splitting is not encryption.** It is a distribution/labelling convenience; it
  provides **no confidentiality**. Encrypt the input first (`ffimzo encrypt`) if
  secrecy is the goal.
* Integrity here is SHA-256 **for accidental corruption and for detecting a
  tampered part set the manifest does not match**. The manifest itself is
  unauthenticated: an attacker who can rewrite both the manifest and the parts
  consistently can produce a different file that still verifies. There is no key
  and no signature. If the manifest must be trusted, put it (or the whole
  directory) inside an OMZIFF v1 container.
* The parts are a raw byte split; there is no per-part header and no compression.

## 6. Versioning

The marker line names the version. v1 is the only defined version; a future v2
would use a new marker and this document would gain a section for it. Tools must
reject a manifest whose marker they do not recognise (`FileError::SplitManifest`).
