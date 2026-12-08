# WO23 — recovery of the interrupted WO22

Base: `be0860c`. The work started with ten modified tracked files and one
untracked file, not a committed WO22 milestone. The initial diff was inspected
before editing. No inference of completion is made from added documentation.

## Reconstruction: every inherited hunk group

| File / inherited changes | Finding / purpose | Status at WO23 entry |
|---|---|---|
| `Cargo.toml`: workspace 1.85 → 1.89; sha2 0.11.0 → 0.11.1 | Toolchain/advisory work, not F1–F7 | Versions changed; old comments and build/security docs still contradicted them. |
| `Cargo.lock`: aes 0.9.2 → 0.9.4; ctutils 0.4.2 → 0.4.8; sha2 0.11.0 → 0.11.1, checksums | Same | New graph present; no audit report. |
| `signals.rs`: function → pointer → sighandler_t cast | New-toolchain lint compatibility, not a review finding | Code present; no recorded final gate. |
| `app.rs`: helper import; encrypt/decrypt empty-password guards | F3 | Both render paths guarded, but no execution evidence yet. |
| `app.rs`: Startup password-file field; preset loading; field initialization; file reader | F3 capture consequence | Supplies a nonempty wrong password for real authentication-error shots. Reader originally decoded lossily and falsely claimed first-line semantics. |
| `app.rs`: Decrypt protection/override sentence | F7 | Source sentence corrected; screenshot still old. |
| `logic.rs`: empty-password constant/helper; both worker guards; headless test | F3 | Implementation and test present, neither independently verified in WO22. |
| `main.rs`: usage/environment docs, password-file startup/argument parsing | F3 capture consequence | Plumbing present; no new screenshots. |
| `COMPARISON.md`: rows 3/4 changed provenance to RE-07; row 11 claimed 15 images | F5 / F1 (and F6 checker claim) | F5 partly qualified but raw properties still missing. F1 claimed nonexistent split/merge images. Row 16 was untouched and still invalid (F2). |
| GUI README: toolchain/backend/reproduce text, checker section, Split/Merge rows, hash figures, decrypt error wording, limitations | F1/F3/F4/F6/F7 + toolchain | F4 numbers corrected in text; other new image claims unverified. No new PNGs existed. |
| `gui_capture.sh`: PPM/check/convert/retry flow, SHOTS, extra split/merge shots, password-file error fixtures | F6/F1/F3 | Untested; conversion exit ignored; combined `local` assignments used a variable before binding; still wrote logs/fixtures to shared `/tmp`. |
| New `gui_shot_check.py`: PPM parser, theme-colour/coverage/corner test, PNG writer/CLI | F6 | Untracked heuristic, unverified; prose overstated identity guarantees. |
| `measure_perf.py`: post-exec VmHWM polling, legacy contrast/self-check, output wording, force on repeat runs | F2 | Better method present, but no fresh measurements; sampling limit unstated, zero samples/child failure could still look like a benchmark; old numbers remained in comparison/progress. |

## WO23 implementation changes beyond the partial work

- Keep the pin lift and document Rust >=1.89 / tested 1.99.1 explicitly; no
  system-default change. Correct stale resolver/toolchain comments and the
  existing dependency document's mistaken claim that rustix is not built on Linux.
- Retain both layers of the F3 guard. Password-file reading now refuses invalid
  UTF-8 rather than silently changing bytes; trailing CR/LF stripping applies to
  the whole file, matching CLI behaviour for UTF-8 input. The read buffer is
  zeroizing. This GUI text-field convenience is not a binary-password interface.
- Capture fixtures/logs stay under target; clean up the child on exit; missing
  fixture/CLI, bad shot name, failed conversion or failed publication cannot
  print capture success. Describe the surface test as a heuristic, not arbitrary
  window authentication. Replay a real desktop grab for the negative regression.
- RSS sampling is explicitly a lower bound on lifetime peak (last-sample/exit
  gap); fail on zero samples or nonzero child exit. A parent allocation control
  demonstrates that the new child metric does not follow parent RSS.
- Re-extract raw spin-edit properties from the actual static memory image, with
  source hash, offset, parse length and reproduction command. Rows 3/4 cite that
  evidence instead of attributing values to a control-name list.

Final verification results are recorded in the closeout section added after the
runs complete; raw evidence belongs under `docs/security/evidence/wo23/` and
`docs/security/evidence/audit/`.
