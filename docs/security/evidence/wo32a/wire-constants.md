# WO32a — immutable wire-constant ledger (pre-rename freeze)

These are the exact byte strings the ffimzo rename **must not touch**. Each one is
either written into a file on disk or bound into a cryptographic tag, so changing
it silently breaks files that already exist. All are proven present by
`verify-wire-constants.sh` (transcript: `grep-wire-constants.txt`, verdict
`ALL PRESENT`) and, where the constant is stored, by
`wire-constants-ondisk.txt`.

The rename work order (32b) may change *naming* — binary name, crate names, docs,
help prose, the GUI title — but every row in the table below stays byte-identical.

## 1. The ledger

| # | constant (exact bytes) | file:line | where it lives | if a rename changed it |
|---|---|---|---|---|
| 1 | `OMZIFF` (6 bytes) | `crates/omziff-core/src/format.rs:35` | first 6 bytes of every `.omziff` container | every existing container becomes "not an OMZIFF container: bad magic"; every new container unreadable by older builds |
| 2 | `omziff/v1/chunk` | `crates/omziff-files/src/container.rs:33` | AEAD **associated data** prefix for every chunk | decryption of every existing container fails the per-chunk tag (silent, looks like a wrong password) |
| 3 | `omziff/v1/final` | `crates/omziff-files/src/container.rs:35` | AEAD **associated data** prefix for the final whole-file tag | final-tag verification fails on every existing container |
| 4 | `omziff-modern split manifest v1` | `crates/omziff-files/src/split.rs:64` | first line of every `.omsf` manifest | `merge` rejects every existing manifest as malformed |
| 5 | `omsf` (the `.omsf` extension) | `crates/omziff-files/src/split.rs:66` | suffix of every split manifest file | new `split` output would not be found by `merge`/GUI defaults; existing manifests still readable only by explicit path |
| 6 | `.part` | `crates/omziff-files/src/split.rs:68` | infix between manifest name and part index (`x.omsf.part001`) | the manifest names parts by this infix; a rename orphans every existing part set |
| 7 | `OMZIFFMOD-APPEND-TRAILER-v1` + 5 NUL = 32 bytes | `crates/omziff-files/src/append.rs:73` | last 32 bytes of every 424-byte `oapx` trailer | `append --list` / `--extract` cannot find the chain on any existing carrier |
| 8 | `omziff-modern decoy manifest v1` | `crates/omziff-files/src/decoy.rs:56` | first line of every decoy manifest | `decoy --remove` refuses every existing manifest |
| 9 | `.decoy-manifest` | `crates/omziff-files/src/decoy.rs:58` | default decoy manifest suffix | new runs no longer collide with (i.e. can silently create a second manifest beside) an existing one |
| 10 | `.omziff` | `crates/omziff-cli/src/main.rs:360`, `crates/omziff-gui/src/app.rs:552` | default container output extension | naming only — see notes; included because it appears in `--help`, the GUI hints and shell history, and the CLI strips it on decrypt (`main.rs:367`) |
| 11 | `magic:            OMZIFF` (the `info` line) | `crates/omziff-cli/src/main.rs:522` | stdout of `omziff info`, no password needed | any script/check that greps the header field breaks (the acceptance script greps `magic:  *OMZIFF`) |

Proven present by `grep-wire-constants.txt` (13 entries, each exactly one match)
and by `wire-constants-ondisk.txt` (the first six bytes of the frozen containers,
line 1 of the frozen manifests, and offset 431 of the frozen append carrier are
the literal magic).

## 2. The requested `.oapx` extension does not exist

The work order lists "the `.omsf` / `.oapx` extensions". **`.omsf` is a real
on-disk extension (§1 row 5). `.oapx` is not.** Nothing in the source defines an
`.oapx` extension, and no CLI path appends or strips one:

```
$ grep -rn --include='*.rs' -F '"oapx"' crates/ | grep -c .
0
```

`oapx` appears only as a *label* for the append **framing**, in `--help` and
`append --list` prose (`crates/omziff-cli/src/append.rs:15,122`) and in docs.
Appended output is written **into an existing carrier file**, which keeps its own
name — there is no `.oapx` artifact to protect. The real append wire constant is
the 32-byte trailer magic (§1 row 7). This correction is recorded rather than
inventing an extension so the ledger stays honest.

## 3. Additional exact-match strings a naive rename would break

Found while building the ledger; not on the requested list but the same class
(the string is *in a file on disk* or in a checked output):

| constant | file:line | note |
|---|---|---|
| `OMZIFF` inside `not an OMZIFF container: bad magic` | `crates/omziff-core/src/error.rs:13` | user-facing error text, matched by nothing on disk; changing it is allowed but is a test-visible string change |
| `.omziff-tmp-` / `.omziff-new-` | `crates/omziff-files/src/tempout.rs:62,66` | temporary-name prefixes (and the `randbytes` pattern `.{}.omziff-rand-{}`, `crates/omziff-files/src/randbytes.rs:229`). Not wire format — no existing file references them — but listed so a rename does not churn them by accident and break the temp-hygiene tests |

Not included and deliberately so: the decoy filler extensions (`crates/omziff-files/src/decoy.rs:75`
`".bin" ".dat" ".tmp" ".bak" ".cache" ".img"`) are generic filler names, not our
format; and `omziff` as the Clap program name / GUI app id / eframe window title
(`crates/omziff-cli/src/main.rs:40`, `crates/omziff-gui/src/main.rs:121,125`) is
naming with no on-disk artefact.

## 4. Non-string wire constants (for completeness)

These are format fields, not strings, but they freeze with the same intent — the
rename must not change any of them:

| field | value | file:line |
|---|---|---|
| `FORMAT_VERSION` (u16, LE at offset 6) | `1` | `crates/omziff-core/src/format.rs:38` |
| `SALT_LEN` (u8 at offset 22) | `16` | `crates/omziff-core/src/format.rs:41` |
| `DEFAULT_CHUNK_SIZE` (u32) | `65536` | `crates/omziff-core/src/format.rs:44` |
| append `TRAILER_LEN` | `424` | `crates/omziff-files/src/append.rs:76` |
| cipher ids | `1` = AES-256-GCM, `2` = XChaCha20-Poly1305 | `crates/omziff-core/src/algorithm.rs:13,15` |
| kdf id | `1` = Argon2id (version `0x13`) | `crates/omziff-core/src/algorithm.rs:77` |
