# Scope decisions (2026-11-09)

Two scope decisions taken by the maintainer on 2026-11-09. They are recorded here, in
the repository, because both change what an order may claim. The orchestration authority
is the programme document's Amendment 3, kept with the private working notes; this file
is the copy that ships with the source.

## 1. Windows is pinned, not dropped

**Decision:** all Windows *execution* is deferred until Linux functionality is complete. The
Linux build is the release.

What that means concretely:

* `dist/` keeps the historical omziff 0.1.0 artefact. The cross-compiled Windows executables stay
  **unexecuted**, and every sentence about them stays labelled as such.
* No order, doc or commit message may make a Windows behaviour claim. The `windows-untested` and
  `both-code-only` rows in [ACTION-CONTRACTS.md](ACTION-CONTRACTS.md) stay exactly as written,
  limits included.
* Nothing rebuilds Windows as a release gate. The Linux release candidate is packaged and reviewed
  on its own; if the Windows artefacts travel with it, they travel clearly labelled as unexecuted,
  or they are held back.
* Destructive cleanup remains Linux-only, following the `shred_portable.rs` precedent (it fails
  closed off-Linux).
* **Reversal condition:** a Windows host exists and `dist/verify-on-windows.ps1` output is recorded
  as evidence under `docs/security/evidence/<wo>/`. Until that evidence exists, the pin holds and
  no Windows claim is permitted.

This is a deferral, not an abandonment: the code that guards Windows behaviour stays in the tree and
stays tested to code level. What is missing is an execution environment.

## 2. UI stack stays on eframe/egui 0.32.3; Electron is a documented fallback

**Decision:** keep the current Rust-native GUI (`eframe`/`egui` 0.32.3, glow backend) and build the
theme on top of it. An Electron shell is the fallback if the native stack proves restrictive, not the
plan.

Why the native stack is sufficient for what is required: the design language needs design tokens,
two themes (dark and light), a condensed display face, tight corner radii, deliberate spacing, and
contrast checks enforced as tests. In egui those are `Visuals`, `FontDefinitions` with embedded
static TTFs, corner radius, spacing and ordinary unit tests over the token table. Nothing required
needs CSS layout, a DOM, or browser animation.

Why Electron is not the default: it would add a Chromium runtime and a JavaScript toolchain to a
project that is primarily Rust, and it would break the distribution discipline the project already
relies on — offline `--locked --offline` builds, one cross-compiled artefact, and a `SHA256SUMS`
file that covers what ships.

**Fallback trigger — any one of these, written down before any Electron work begins:**

1. The theme work cannot express a named required design element after two documented attempts, with
   the failing element named.
2. A later feature needs rendered web content (HTML/CSS/JS) inside the application.
3. The GUI must ship to a platform where eframe cannot run.

If the trigger is hit, the shape is an Electron shell over the existing Rust core, either as a
sidecar binary or a napi-rs addon. The crypto, CLI and file layers stay Rust and unchanged, and the
artifact and hash gates continue to cover them.

## 3. Linux first

Full Linux functionality is the target of this phase: the theme, the minimum daily-usability set,
the cleanup suite (dry-run first, then a separately gated destructive backend), the generated
explanations and runbooks, and a packaged, independently reviewed Linux release candidate.
