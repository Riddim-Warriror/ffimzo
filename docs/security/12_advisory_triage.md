# Dependency-advisory triage (WO23) — cargo audit is now runnable

**Tool:** `cargo-audit 0.22.2`, installed with the rustup 1.99.1 toolchain into
this host's ignored `target/wo23-tools/` (no system/profiles state changed;
the system default toolchain was not altered). **Nothing is suppressed:** zero
`--ignore`, zero target filters (`--target-os`/`--target-arch`), a freshly cloned
RustSec database, and the committed `Cargo.lock`.

**Runs:** `docs/security/evidence/audit/cargo-audit-before.txt` (pre-fix) and
`cargo-audit.txt` (final, exit 0). Both used the same database revision
`965bf9ad083b58e6340d65829d85217b18be9290` (cloned during this work order) and
loaded 1403 advisories. Machine-readable findings: `cargo-audit-before.json` and
`cargo-audit.json`. Install log: `install.txt` (exit 0, 19m40s).

| run | crates scanned | vulnerabilities | unmaintained warnings | exit |
|---|---|---|---|---|
| before | 459 | **2 high (7.5)** — `RUSTSEC-2026-0194`, `RUSTSEC-2026-0195`, both `quick-xml 0.38.4` | 5 | 1 |
| final | 460 | **0** | 5 | 0 |

## The two vulnerabilities: found in a shipped dependency, fixed here

Both advisories are high severity (CVSS 7.5, availability only) and both were in
**`quick-xml 0.38.4`**, reached only through the **desktop GUI** translation stack:

`ffimzo-gui` → `eframe 0.32.3` → `egui-winit` → `accesskit_winit` →
`accesskit_unix` → `accesskit_atspi_common` → `atspi-common`/`zbus-lockstep` →
**`zbus_xml 5.1.0` → `quick-xml 0.38.4`** (a GUI dependency, not a crypto one; the
CLI never links it — see `audit/cli-dependency-tree.txt` for the CLI-only graph).

* `RUSTSEC-2026-0195` — a start tag with unbounded `xmlns` declarations makes
  `quick-xml`'s `NsReader` allocate ~3x the tag size before the consumer can
  bound it (memory-exhaustion DoS).
* `RUSTSEC-2026-0194` — duplicate-attribute checking was quadratic in the
  attribute count (CPU-exhaustion DoS); a wall-clock timeout cannot interrupt it.

**Exposure, stated plainly.** The input reaching `quick-xml` here is D-Bus
introspection XML from the running session bus (real-world data is XML emitted by
dbus-daemon/systemd), not attacker-supplied document bytes. So the practical
exposure on this host was low, and the DoS arm would require an attacker who can
serve introspection XML to the accessibility stack — but the vulnerable crate was
in the shipped build and is now removed, so no residual risk needs to be argued.

**Fix (no wire-format change).** `cargo update -p zbus_xml --precise 5.2.1`
(`audit/dependency-update.txt`) removed `quick-xml` from the graph entirely and
bumped `zbus_names 4.3.1→4.3.5`, `zvariant 5.9.2→5.15.1`,
`zvariant_derive 5.9.2→5.15.1`. **`quick-xml 0.41.0` remains in the lock, but is
reached only through the `wayland-scanner` build-time proc-macro** (a protocol
code generator; advisory-free), not from any runtime path — for completeness, that
was always a separate, higher, fixed version (`dependency-paths.txt`). Direct pins
and the release profile are untouched; no other crypto/hash/container dependency
moved.

## The five "unmaintained" warnings (informational only)

cargo-audit prints these as `warning:` and they do **not** fail the scan
(`error:`-level items only). All five are transitive GUI/font crates pinned by
`eframe`/`egui 0.32.3`; none is a crypto dependency and none is a vulnerability:

| crate | advisory | reached via |
|---|---|---|
| `paste 1.0.15` | RUSTSEC-2024-0436 (unmaintained) | `egui`/`eframe` ecosystem (proc-macro) |
| `ttf-parser 0.25.1` | RUSTSEC-2026-0192 (unmaintained) | `egui` → `epaint` → `ab_glyph` (font parsing) |
| `zbus_names 4.3.5` | RUSTSEC-2026-0371 (unmaintained) | `accesskit_unix`/`atspi` (accessibility) |
| `zvariant 5.15.1` | RUSTSEC-2026-0370 (unmaintained) | `accesskit_unix`/`atspi` |
| `zvariant_derive 5.15.1` | RUSTSEC-2026-0372 (unmaintained) | `zvariant` (proc-macro) |

**Decision:** acceptable and disclosed, not ignored silently. They are upstream
`egui`/`zbus` ecosystem status warnings with no patched release inside the pinned
`eframe 0.32.3` tree; moving off them means a GUI-toolkit upgrade, out of scope
here. None carries a CVE or a vulnerability arm, so no exposing code path is
unpatched. Paths: `audit/dependency-paths.txt` / `-after.txt`.

## Residual, in the exact words it deserves

The scan covers **the crate graph resolved in `Cargo.lock` at this revision**,
against the RustSec database revision named above. It does *not* cover
non-Rust data (the reverse-engineering target), syscall misuse in this
repository's own code, `cfg(windows)` code that is not compiled here, or
advisories published after the database revision. Note also that cargo-audit
scanned dependencies of the whole workspace including target-gated crates
(`--locked`, no target filter): the 459/460-crate count is the full lock graph,
which is why GUI-only advisories appeared.

## Reproduce

```sh
export PATH="$HOME/.rustup/toolchains/stable-aarch64-unknown-linux-gnu/bin:$PATH"
unset RUSTC RUSTC_WRAPPER RUSTC_WORKSPACE_WRAPPER
CARGO_HOME="$PWD/target/wo23-cargo" \
  cargo install cargo-audit --locked --root "$PWD/target/wo23-tools" --target-dir "$PWD/target/wo23-audit-build"
git clone --depth 1 https://github.com/RustSec/advisory-db.git target/wo23-advisory-db
env -u PYTHONPATH .venv/bin/python scripts/wo23_audit.py   # rewrites audit/cargo-audit.{txt,json}
```

The `paste@1.0.15 --target all` path lookup needs a `wasip2` download and fails
under `--offline`; the runtime Linux graph above is complete without it.
