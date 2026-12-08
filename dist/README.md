# `dist/` — cross-compiled Windows artifacts and the portable ZIP (Phase 11 **incomplete**)

> **HISTORICAL — SUPERSEDED AT THE PACKAGING ORDER (WO32b).** Everything in this
> directory is the **omziff 0.1.0** artifact set, produced *before* the product
> was renamed to **ffimzo**. The three `.exe` files and the portable ZIP keep
> their original `omziff-*` names and their recorded hashes: they are **frozen
> and were not rebuilt** by the rename. This is deliberate — a rebuild here would
> produce an intermediate that no one reviews; the artefact set will be rebuilt
> (as `ffimzo-*`) only when Windows packaging is actually redone. The pre-rename
> crate/product names therefore still appear in the artefact names, in
> `verify-on-windows.ps1` and in `WINDOWS-HANDOFF.md`; that is intentional, not
> drift. Nothing here has been executed on Windows.

Three Windows PE executables and one portable ZIP, all cross-compiled **from
this aarch64 Linux host**. They are the only Windows artifacts that exist for
this project. **Phase 11 (Windows packaging) is not complete** and none of these
files is a release you should run: *packaging* now exists as an archive, but
nothing here has ever been executed on Windows.

Read the labelling before using anything here. It is mandatory and precise.

**WO31 refresh:** all three PEs were rebuilt from the fixed sources (11 CLI
subcommands, including `randbytes`, plus the GUI Random bytes control). Build
inputs are recorded in `docs/security/evidence/wo31/build-inputs.sha256` and
match the source files committed with this refresh. `randbytes` is present as a
literal string in every image; this is a static content check, not execution.

## What is here

| file | what it is | size (bytes) | SHA-256 |
|---|---|---|---|
| `omziff-cli-x86_64-msvc.exe` | CLI, `x86_64-pc-windows-msvc` | 1662464 | `70c5f7aa2a75ecec503f93599156026f7fd2876c88b8e1879db068e95e9c1f0d` |
| `omziff-gui-x86_64-msvc.exe` | GUI, `x86_64-pc-windows-msvc` | 6227968 | `a2641eb97a8bb050b34101e51bd0c3273797212a66c0679e5f7bfd6a68f0ee00` |
| `omziff-cli-x86_64-gnu.exe` | CLI, `x86_64-pc-windows-gnu` | 3455585 | `d98a63c92444e5eb1b29e29f4f580f7b8ee441ea6c242dd536a021831cd78348` |
| `omziff-0.1.0-x86_64-msvc-portable.zip` | portable archive (the two MSVC PEs + `README-PORTABLE.txt` + `LICENCE-NOTICE.txt` + `SHA256SUMS`) | 3394007 | `178e3c04fab6e2faa27d65a72e52f294caf246a2dca6353e691af9f73046d254` |

Machine-readable hashes: `SHA256SUMS` (the three `.exe` files) and
`SHA256SUMS.zip` (the ZIP's own hash). `sha256sum -c` verifies each; a copy of
the per-file static parse is in
`docs/security/evidence/wo31/pe-*.json`.

## The portable ZIP

`omziff-0.1.0-x86_64-msvc-portable.zip` is a **packaging artifact** — nothing
more. It contains a single top-level directory
`omziff-0.1.0-x86_64-msvc-portable/` with the two `x86_64-pc-windows-msvc`
executables (CLI and GUI), `README-PORTABLE.txt` (the labelling, repeated for
the end user), `LICENCE-NOTICE.txt` (clean-room / redistribution notice) and a
`SHA256SUMS` covering the two executables it ships. The GNU target binary is
**not** in the ZIP; its name says `-msvc-`.

The GUI binary is included only because it is a **console-subsystem** PE (§4
below), so Windows will start it from a console without a subsystem mismatch — it
is a windowed application, not a console tool, and its Windows behaviour is
entirely unverified. See `README-PORTABLE.txt` inside the ZIP.

**Size note (WO31).** The WO31 executables are built from modified sources, so
they are not byte-comparable to the WO25 ones and no size delta is a
compatibility claim. The MSVC and GNU CLI binaries require different runtimes
and must not be kept in the same directory on Windows.

Packaging was verified without entering the tree: `unzip -t` reports no errors;
the archive was extracted to a disposable directory under the git-ignored
`target/`, `sha256sum -c` passed there, and the extracted executables' hashes
equal the originals' — byte-for-byte, and the full `scripts/pe_signature_check.py`
parse of each extracted file is identical to the committed parse of the original
(`docs/security/evidence/wo31/`). A portable ZIP is a packaging artifact, not a
compatibility claim: it does not make any of the statements below less true.

## Mandatory labelling — every line below is verified, not asserted

1. **Cross-compiled on aarch64 Linux.** Host: Raspberry Pi, aarch64, `rustc`/
   `cargo` **1.99.1**. The MSVC target was built with the `llvm`-based
   `cargo-xwin` route and the GNU target with the mingw-w64 toolchain; both are
   cross-compiles, produced on Linux, not native Windows builds.
2. **Never executed.** There is no Windows host and no Wine here, and no Windows
   emulator was used. Nothing in this directory has ever run. Every statement
   about runtime behaviour on Windows is therefore **unverified**.
3. **Not code-signed.** The PE security data directory (**index 4**) was parsed
   directly from the bytes for all three images: `win_certificate_file_offset = 0`
   and `certificate_table_size = 0`, i.e. the security directory is `0/0` and the
   images embed **no** Authenticode certificate table (`WIN_CERTIFICATE`). They
   are unsigned. This is a statement about an *embedded* signature only; it says
   nothing about any external catalog or overlay signing (there is none).
4. **Console subsystem.** All three — **including the GUI binary** — declare
   `Subsystem = 3` (`IMAGE_SUBSYSTEM_WINDOWS_CUI`, console) in the PE optional
   header. This is *because* `#![windows_subsystem = "windows"]` is set nowhere in
   `crates/ffimzo-gui`: the binary is built as an ordinary console-subsystem Rust
   program. **Do not describe `omziff-gui-x86_64-msvc.exe` as a GUI-subsystem
   executable** — it is not one, and running it may show a console window.
5. **Windows GUI behaviour unverified.** The egui/eframe GUI has only ever been
   built and run on Linux/Wayland. Nothing about its Windows rendering, input,
   windowing backend, clipboard or native-dialog behaviour has been observed.
6. **No installer.** There is no installer, no MSI and no self-extracting
   bundle. The portable ZIP above is a plain archive of files: unpacking it does
   not install, register or modify anything, and there is no uninstall step
   beyond deleting the files. (WO25b produced the bare `.exe` files with no
   archive; WO29 added the ZIP. Neither is an installer.)

## Reproduction

```sh
# From the repo root, using the already installed Rust 1.99.1 Windows targets,
# cargo-xwin 0.23.1, LLVM 19 and mingw-w64; no toolchain download required.
# WO31 copied ~/.cache/cargo-xwin to target/wo31-cache/cargo-xwin and merged
# missing cached ~/.cargo/registry/cache/*.crate archives into target/wo24-cargo.
# target/wo31-tools contains clang-cl / lld-link / llvm-lib symlinks to LLVM 19.
bash docs/security/evidence/wo31/build-windows.sh
# Regenerate hashes and ZIP (fixed metadata, sorted entries, deflate level 9):
python3 docs/security/evidence/wo31/package.py
# Full Linux gates, both-cipher interop and static PE / extracted-ZIP checks:
python3 docs/security/evidence/wo31/gates.py
# Check that sources still match those used for these builds:
sha256sum -c docs/security/evidence/wo31/build-inputs.sha256
```

## What is *not* claimed

- **Not a Windows compatibility claim.** A cross-compiled artifact *existing* (in
  a ZIP or not) is not Windows compatibility: nothing has been executed, the GUI
  is unverified, and the `cfg(windows)` code paths (`shred` reparse/system-
  directory guards; the `signals.rs` fallback-temp handler, which compiles to a
  **no-op** off POSIX) are unbuilt-and-unrun or no-op on this target. See
  `TASKS.md` → "Phase 11".
- **Not self-contained.** The MSVC images import `VCRUNTIME140.dll` and the
  Universal CRT (`api-ms-win-crt-*.dll`, parsed from the import directory), so
  they need the Visual C++ 2015–2022 x64 runtime present on the target — "portable"
  here means "no installation step", not "statically linked". Unverified by
  execution.
- **Not a distribution.** No installer, no signature, no release notes, no support.
- **Not a security deliverable.** These files have not been audited or run.

The Linux build in `target/release/` is the platform this project is actually
verified on; see the repository `README.md`, `SECURITY.md` and `PROGRESS.md`.
