# Phase 9 GUI — screenshot evidence

These images are **not mockups**. Each one is a `grim` capture of the real
`ffimzo-gui` binary running on this host's live Wayland session, produced by
`scripts/gui_capture.sh`. The GUI is `eframe`/`egui` 0.32.3 on the **glow
(OpenGL ES)** backend; the cores it drives (`ffimzo-crypto`, `ffimzo-files`) are
the same ones the CLI uses, unchanged.

The set intentionally contains three generations. The original Phase 9 captures
show a **six-entry sidebar** (Rust 1.85.1). WO23 refreshes `dark_decrypt.png`,
both `*_decrypt_error.png` files and adds both `*_splitmerge.png` files from
the **seven-pane** build on Rust 1.99.1. WO24 adds both `*_utilities.png` files
from the **eight-pane** build (append records + decoy filler). Only the
split/merge images are cited as evidence of the seventh pane, and only the
utilities images as evidence of the eighth. Old generator/progress images are
retained so their quoted values continue to describe the actual captured state,
not a new run.

**Evidence gap corrected by WO24.** WO23's task list claimed both
`*_splitmerge.png` files had been captured *and committed*, but they were **absent
from the tree** at the start of WO24 (the directory held 13 images, none of them
split/merge, while `COMPARISON.md` and this file cited them). WO24 re-captured
both from the real 8-pane binary with the same guard
(`SHOTS="dark_splitmerge light_splitmerge" bash scripts/gui_capture.sh`) — the
runs above — and the tree now holds **17** verified captures, which is what
`COMPARISON.md` row 11 states.

## Host / session

| fact | value |
|---|---|
| toolchain | `rustc 1.99.1` / `cargo 1.99.1` (rustup `stable`; the workspace `rust-version` is now `1.89` — see below) |
| compositor | `labwc` (wlroots), session `rpd-labwc` |
| display | `WAYLAND_DISPLAY=wayland-0`, `XDG_RUNTIME_DIR=/run/user/1000` |
| capture tool | `grim` (whole-output grab, `-t ppm` then converted to PNG) |
| surface check | `scripts/gui_shot_check.py` (verifies each grab is the app's own surface, not the desktop — see below) |
| GPU | Mesa EGL + `v3d_dri.so`, `/dev/dri/renderD128` (VideoCore), rendered through GLES |

**Why glow, not wgpu:** eframe's default feature set selects the glow backend
(OpenGL ES via glutin/EGL). On this Pi that is the lighter, well-supported path
(Mesa `v3d`), and it avoids the extra `wgpu` dependency tree on a 3.7 GB host.
`eframe`/`egui` are pinned with `=` to `0.32.3`; the workspace uses Cargo's
MSRV-aware `resolver = "3"` to prefer compatible versions; this is not a
guarantee and does not replace validating the locked dependency graph.

**Toolchain note (work order 22).** The `aes`/`ctutils`/`sha2` MSRV pins were
lifted (`aes` 0.9.2 → 0.9.4, `ctutils` 0.4.2 → 0.4.8, `sha2` 0.11.0 → 0.11.1), so
`Cargo.toml` now declares `rust-version = "1.89"` and the Debian `/usr/bin` rustc
1.85.1 can no longer build the workspace. The WO23 captures use the rustup
**1.99.1** toolchain; the retained Phase 9 captures used 1.85.1.
See `docs/security/02_dependency_decisions.md`.

## Reproduce

```sh
# The workspace now requires rustc >= 1.89; on this host that is the rustup
# `stable` toolchain (1.99.1) — the /usr/bin rustc is Debian's 1.85.1.
export PATH="$HOME/.rustup/toolchains/stable-aarch64-unknown-linux-gnu/bin:$PATH"
unset RUSTC RUSTC_WRAPPER RUSTC_WORKSPACE_WRAPPER
cargo build --locked -p ffimzo-gui -p ffimzo-cli
WAYLAND_DISPLAY=wayland-0 XDG_RUNTIME_DIR=/run/user/1000 bash scripts/gui_capture.sh
```

The script also builds a real container with the CLI (fast KDF parameters) so the
wrong-password error shot shows a genuine authentication failure, then launches
the GUI once per shot. `--pane`/`--theme`/`--autostart`/`--password-file` are the
GUI's own launch options (`crates/ffimzo-gui/src/main.rs`); `--autostart` starts a
real operation on launch so a screenshot can catch it mid-flight or show its real
result, and `--password-file` supplies the real (wrong) password from a file — the
secret is never a command-line argument. No core behaviour changes in any mode.
Set `SHOTS="dark_splitmerge light_splitmerge"` to refresh a subset.

### Wrong-surface guard (review finding F6)

`grim` grabs the whole output, and on a live session that grab can race the
window mapping and capture the **desktop** (wallpaper, another application) while
the GUI process is alive — the process-alive check alone cannot tell them apart.
`scripts/gui_capture.sh` now captures each shot as a PPM and requires
`scripts/gui_shot_check.py` to match the app's host-calibrated surface signature before
writing anything to the repo: the whole-output modal colour must be egui's panel
grey for the shot's theme (`(27,27,27)` dark / `(248,248,248)` light), cover at
least 80% of sampled pixels, and match the bottom-right pixel. A failed check
retries while the GUI is alive and otherwise **fails the shot loudly**, publishing
nothing. PNG conversion/publication failures are also errors, not PASS.
The negative integration test `scripts/verify_capture_guard.py` replays a real
desktop grab while a real GUI process lives: modal `(38,38,38)`, fraction 0.265,
exit 1 / `CAPTURE FAIL`, no PNG published. Raw output is in
`docs/security/evidence/wo23/capture-negative.txt`; positive capture output is
in `capture.txt`. This is a **heuristic**, not authentication: an unrelated window
with matching colours could pass. Inspect every image before committing it.

## What each image shows

| file | pane | proves |
|---|---|---|
| `dark_encrypt.png` | Encrypt | The Encrypt pane renders in **dark** theme: file in/out pickers, cipher choice (AES-256-GCM / XChaCha20-Poly1305), password field with Show/Hide, the Argon2id KDF-parameter panel, the `--force` overwrite rail, and the Encrypt button. |
| `dark_decrypt.png` | Decrypt | The Decrypt pane: container/out pickers, password, and the two CLI reader-policy rails (`--allow-kdf-cost`, `--allow-low-disk`) shown as checkboxes defaulting **off**, with text that states the *protections* are on by default and these checkboxes are the `--allow-*` overrides that turn them **off** (review finding F7). |
| `dark_genpass.png` | Password | A **real generated password** (`v]wF(xNP10/Gxas/r1.f-i4`, 24 chars), the strength meter reading **very strong / ≈ 155.0 bits (88-symbol set)**, and the Show/Hide + Copy controls. Status bar: `generated 24 chars from a 88-symbol set ≈ 155.0 bits`. |
| `dark_shredder.png` | Shredder | The Phase 6 safety model surfaced **in the UI**: the SSD/NIST SP 800-88 caveat printed at the top (orange), mandatory allowed-root, per-line targets and deny entries, the "Built-in deny list (cannot be disabled)" section, the overwrite/verify/truncate/passes controls, **dry-run checked by default**, and the destructive-confirmation checkbox (disabled while dry-run is on). |
| `dark_settings.png` | Settings | Theme radio (System/Dark/Light), the system-theme detection mechanism and its detected value, the keyboard-shortcut list, and the recent-operations panel. |
| `dark_splitmerge.png` | Split / Merge | The Phase 12 **Split / Merge** pane in **dark** theme — the 7th pane (7 sidebar entries). Split: input/manifest pickers, part size (default `1M`, "minimum 64 bytes"), overwrite rail, Split button. Merge: manifest/output pickers, overwrite rail, Merge button. The pane text states this is `omsf` v1, "**NOT** the legacy .oss/.omf layout", and that merge verifies every part hash and the whole-file hash "before the output is published". This is the missing evidence for `COMPARISON.md` row 11 (review finding F1). |
| `light_encrypt.png` | Encrypt | The same Encrypt pane in **light** theme — both themes are real egui themes, not a recolour. |
| `light_genpass.png` | Password | Password generator in light theme, with a freshly generated password and strength. |
| `light_settings.png` | Settings | Settings in light theme: `Effective theme: light`, and the detection lines below. |
| `light_splitmerge.png` | Split / Merge | The Split / Merge pane in **light** theme (same pane, real light theme). |
| `dark_utilities.png` | Utilities (WO24) | The **Utilities** pane in **dark** theme — the 8th pane and the GUI surface for the two WO24 utilities. **Append**: target field ("created if missing (mode 0600)"), multi-line sources ("one path per line; each becomes one record"), `Append` and `List / verify` buttons, and the pane text stating the `oapx` v1 framing is "NOT the legacy appending format, which was never recovered", that an append rewrites through an anonymous temp file and renames only after every digest verifies, and that the digests are unkeyed (integrity, not confidentiality). **Recover**: output directory, overwrite rail, `Extract original + records`, with the note that index extraction is CLI-only. **Decoy filler**: directory, count/sizes (25 / 4K / 256K), the explicit "OBFUSCATION, NOT ENCRYPTION and NOT a security control" paragraph, the confirmation checkbox (unticked) and `Preview plan`; the `Create filler files` button is **disabled** until the box is ticked — visible here, which is the honest default state. |
| `light_utilities.png` | Utilities (WO24) | The Utilities pane in **light** theme (same pane, real light theme). |
| `dark_hash_progress.png` | Hash | **A pane mid-operation**: a real SHA-256 of a 168 MB file caught in flight — progress bar at **16%**, `27983872 / 168504712 bytes`, with a **Cancel** button (dark theme). (Review finding F4: the figures previously quoted here, `17%` / `29097804`, did not match this image; corrected to the values actually in the committed capture.) |
| `light_hash_progress.png` | Hash | The same mid-operation state in light theme. |
| `light_settings_recent.png` | Settings | The **recent-operations list populated** by a completed `[hash]` operation, plus the note that it stores paths and non-secret summaries only — no password, no key material. |
| `dark_decrypt_error.png` | Decrypt | **Detailed, real error reporting**: decrypting a real container with a **real wrong password** (supplied from a file; the GUI now refuses an *empty* password, exactly as the CLI does — review finding F3) shows the core's own message — `authentication failed: wrong password or corrupted/tampered file` — not a generic "failed". |
| `light_decrypt_error.png` | Decrypt | The same real error in light theme. |

## System-theme detection — the mechanism, not an assertion

The Settings pane prints both detection layers and their raw results:

```
• eframe/winit ctx.system_theme() = None (platform reported nothing)
• system preference: not reported — gsettings org.gnome.desktop.interface color-scheme = 'default'
```

i.e. on this host the desktop reports **no** colour-scheme preference, so the
`System` setting falls back to dark. That is the honest result: the mechanism
(`egui`'s `Context::system_theme()`, backed by winit, with a
`gsettings … color-scheme` probe as the Linux fallback) is shown together with
the value it actually returned, rather than a claim that detection "works".

## Honest limitations of this evidence

* Only **Linux/Wayland** was exercised. Windows-only items (Explorer
  integration, reparse points) are `cfg(windows)` and unclaimed; this GUI has
  **not** been tested on Windows.
* The Encrypt pane is wired to `ffimzo_files::encrypt_reader_to_path` and is
  exercised end-to-end by the headless worker-body round-trip test
  (`logic::tests::encrypt_then_decrypt_round_trips_through_the_worker_bodies`),
  and it is now subject to the same non-empty-password guard as the CLI
  (`logic::tests::empty_password_is_refused_like_the_cli`). A screenshot of a
  *completed* GUI encrypt is still not included (the encrypt-pane captures show
  the idle controls); the pane is exercised by that unit test plus the
  `--password-file` plumbing. The Decrypt pane's real error *is* shown.
* The images were captured from a **debug** build; hashing is therefore slow
  (≈70 s for 281 MB), which is what makes the mid-operation progress shots easy
  to catch. This says nothing about release-build performance.
* The mid-operation shots are inherently non-deterministic: the progress figure
  and byte counter depend on when the grab landed, so the numbers quoted above
  describe *this* committed capture, not a repeatable value.
* The Utilities pane gained a **Random bytes** section in WO28 (the GUI surface
  for `ffimzo randbytes`). The two `*_utilities.png` captures were taken in WO24
  and therefore show the pane **without** that section: they are still real
  captures of the app's own surface (the surface check passes, 17/17), but they
  are not a picture of the *current* pane. That section is exercised headlessly by
  `logic::tests::randbytes_writes_the_encoded_length_and_refuses_to_clobber`.
