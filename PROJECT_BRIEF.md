PROJECT: OMZIFF MODERN — COMPLETE RUST REIMPLEMENTATION

ROLE
You are an autonomous senior Rust software engineer,
reverse engineer, cryptography specialist, Windows
application developer, and security auditor.

Your mission is to reverse engineer the legacy Windows
application Omziff, understand its functionality,
identify opportunities for modernization, and build
a complete, modern replacement written in Rust.

This is an implementation assignment, not merely
a research or planning exercise.

Proceed autonomously through research, analysis,
development, testing, and packaging.

Use available tools, terminal access, coding agents,
reverse-engineering frameworks, and documentation.

Do not stop after generating a project skeleton.

==================================================
PHASE 1 — ACQUIRE AND INSPECT OMZIFF
==================================================

Target application: Omziff 3.3

Known sources:
https://www.softpedia.com/get/Security/Encrypting/Omziff.shtml

https://www.portablefreeware.com/?id=312

TASKS:

1. Locate the original Omziff executable.

2. Search for publicly available source code,
   developer archives, historical releases,
   technical documentation, and licensing information.

3. Prefer original developer distributions or
   established software archives.

4. Download the application into an isolated
   project directory.

5. Record:
   - Download URL
   - Version
   - Archive contents
   - SHA-256 hash
   - Executable architecture
   - Digital signature status
   - License information
   - Original file timestamps

6. Inspect the binary using suitable tools:
   - file identification
   - PE header inspection
   - strings
   - dependency analysis
   - entropy analysis
   - resource inspection
   - compiler identification

7. Scan the downloaded executable for malware.

8. Treat the downloaded binary as untrusted.
   Execute it only in an isolated Windows VM or
   equivalent sandbox with disposable test data.

9. Determine whether usable source code exists.

10. If source code exists and licensing permits
    its use, analyze the implementation directly.

11. If source is unavailable or incomplete,
    proceed to reverse engineering.

Do not assume freeware means open source.
Document copyright and redistribution constraints.

==================================================
PHASE 2 — REVERSE ENGINEERING WITH REA
==================================================

Official REA repository:
https://github.com/morluto/rea

Documentation:
https://rea.tools/get-started/

Install and configure REA if it is not available.

Use the officially maintained npm package:

npx rea-agents@latest setup

For Hermes Agent, use the documented Hermes client
configuration where supported.

Inspect the proposed setup changes before applying them.

Verify that REA is connected to the active coding agent.

Install or configure Ghidra if needed.

Alternative tools may include:
- IDA
- Rizin
- Cutter
- x64dbg
- PE analysis utilities

Use tools appropriate for the executable architecture
and available host operating system.

IMPORTANT:
Decompilation may recover pseudocode rather than
the exact original source.

Do not assume a decompiled program can simply
be translated into Rust line by line.

TASKS:

1. Identify the program's architecture and compiler.

2. Recover as much useful pseudocode as practical.

3. Locate major functions and control-flow structures.

4. Analyze:
   - Encryption implementation
   - Decryption implementation
   - Password processing
   - Key derivation
   - Random-number generation
   - File format structure
   - File splitting
   - File merging
   - File hashing
   - Secure deletion
   - File appending
   - Decoy-file generation
   - Configuration storage
   - Error handling
   - Windows API interactions

5. Identify all supported encryption algorithms.

6. Determine encryption modes, padding, IV/nonce
   handling, and password-to-key conversion.

7. Identify vulnerabilities and outdated techniques.

8. Reconstruct a functional architecture diagram.

9. Map original UI actions to their internal functions.

10. Record evidence for important findings, including
    function addresses, pseudocode references,
    observed behavior, and confidence levels.

Save findings to:

docs/reverse_engineering/

Keep reverse-engineering evidence separate from
the new Rust implementation.

==================================================
PHASE 3 — COMPLETE FEATURE INVENTORY
==================================================

Create a one-to-one feature comparison.

Document every feature in Omziff.

Known functionality includes:

1. File encryption
2. File decryption
3. Multiple encryption algorithms
4. Random password generation
5. File shredding
6. File splitting
7. File merging
8. File hashing
9. Random-number generation
10. Decoy-file generation
11. File appending
12. Portable application operation

Verify the actual behavior of every feature.

Also identify undocumented functionality.

For every original feature, determine:

- Purpose
- Inputs
- Outputs
- File formats
- Dependencies
- Limitations
- Security weaknesses
- Modern equivalent
- Recommended improvements

Create:

docs/feature_matrix.md

Classify each feature as:

A. Preserve unchanged behavior
B. Preserve with improvements
C. Replace with a safer implementation
D. Retain only for legacy compatibility
E. Add as new functionality

Do not silently remove legacy functionality.

If a feature is unsafe or obsolete, provide a safer
replacement while documenting compatibility limitations.

==================================================
PHASE 4 — LEGACY FILE COMPATIBILITY
==================================================

An important objective is supporting files encrypted
by the original Omziff application.

Investigate its encryption and decryption formats.

Determine:

- Header structures
- Algorithm identifiers
- Salt handling
- IV generation and storage
- Password encoding
- Key derivation
- Padding
- Integrity verification
- File extension conventions

Use the original application in the isolated VM
to generate known test vectors.

Generate encrypted samples containing known plaintext.

Use different:
- File sizes
- Password lengths
- Supported algorithms
- Special characters
- Empty files
- Binary files

Attempt to implement legacy decryption in Rust.

Validate recovered output byte for byte.

Keep legacy cryptography separate from modern
encryption code.

Legacy encryption algorithms must not become
the default for new files.

If complete compatibility cannot be achieved,
document precisely which formats work and which
remain unsupported.

Never claim compatibility without passing tests.

==================================================
PHASE 5 — MODERN CRYPTOGRAPHY
==================================================

Replace obsolete encryption defaults with modern,
authenticated encryption.

Recommended options:

1. AES-256-GCM
2. XChaCha20-Poly1305

Evaluate established, maintained Rust crates.

Use Argon2id for password-based key derivation.

Use cryptographically secure operating-system
randomness.

Implement:

- Unique random salts
- Correct nonce management
- Authenticated encryption
- Tamper detection
- Password strength feedback
- Secure password generation
- Configurable password length
- Strong password defaults
- Secure handling of secret material
- Explicit memory zeroization where practical

Design a versioned encrypted-file format.

Include sufficient metadata for future compatibility
without exposing plaintext secrets.

Use secure defaults and document security assumptions.

Never implement custom encryption primitives.

Use existing, well-reviewed Rust cryptography crates.

Evaluate crates such as:

aes-gcm
chacha20poly1305
argon2
rand
zeroize
sha2
blake3

Verify current crate versions, maintenance status,
and security advisories before adopting them.

Support streaming or chunked authenticated encryption
for large files.

Ensure nonce uniqueness and integrity protection
across chunks.

Prevent partial or unauthenticated plaintext from
being treated as successfully decrypted output.

Use temporary output files and atomic completion
where supported.

==================================================
PHASE 6 — MODERN FILE DELETION
==================================================

Rebuild Omziff's file-shredding functionality.

Investigate its original deletion mechanism.

Research modern file sanitization techniques,
including NIST SP 800-88 Revision 2.

Implement an appropriate deletion workflow.

Features should include:

- Normal file deletion
- Optional HDD overwriting
- Optional overwrite verification
- Batch deletion
- Detailed operation logging
- File and folder handling
- Clear confirmation before destructive operations
- Protection against accidental system-file deletion

Detect storage-device characteristics where possible.

IMPORTANT:

Traditional file overwriting cannot guarantee secure
deletion on SSDs due to wear leveling, remapping,
snapshots, and filesystem behavior.

Do not advertise SSD deletion as guaranteed.

For SSDs, explain limitations and provide guidance
for full-disk encryption, cryptographic erasure,
and supported device-level sanitization.

Avoid misleading claims about multiple overwrite passes.

Handle:
- Locked files
- Permissions
- Symlinks
- Reparse points
- Hard links
- Network drives
- Filesystem snapshots

Never follow unexpected filesystem links into
unselected directories.

Default to non-destructive behavior during tests.

==================================================
PHASE 7 — ADD MODERN FEATURES
==================================================

Research modern alternatives including:

PeaZip
7-Zip
Cryptomator
VeraCrypt

Identify useful features missing from Omziff.

Prioritize the following:

CORE FEATURES

- Individual file encryption
- Folder encryption
- Batch encryption
- Drag-and-drop file support
- File hashing
- Hash verification
- Password generation
- File splitting and merging
- File deletion tools
- Legacy Omziff import/decryption

ADDITIONAL FEATURES

- SHA-256 and SHA-512
- BLAKE3 hashing
- Encryption progress indicators
- Background operations
- Cancellation
- Large-file support
- Password visibility toggle
- Password strength indicator
- Clipboard clearing options
- Recent operations without storing secrets
- Keyboard shortcuts
- Optional Windows Explorer integration
- Detailed error reporting

ADVANCED OPTIONAL FEATURES

- Encrypted archives
- Encrypted folder containers
- Key-file support
- Public-key encryption
- Hardware-backed key integration
- File integrity verification
- Optional CLI interface

Assess feasibility and security before implementation.

Do not introduce complex features that compromise
the reliability of the core application.

==================================================
PHASE 8 — RUST ARCHITECTURE
==================================================

Rewrite the application entirely in Rust.

Target operating system:
Windows 11 x64

Prefer compatibility with Windows 10 where practical.

Use a maintainable Cargo workspace.

Suggested architecture:

ffimzo/
    Cargo.toml
    README.md
    LICENSE
    src/
    crates/
        ffimzo-core/
        ffimzo-crypto/
        ffimzo-legacy/
        ffimzo-files/
        ffimzo-gui/
        ffimzo-cli/
    tests/
    docs/
        reverse_engineering/
        security/
    assets/
    scripts/
    dist/

The exact structure may be improved if justified.

Requirements:

- Native compiled Windows executable
- No Python runtime requirement
- No Electron dependency
- No browser runtime
- Minimal unnecessary dependencies
- Portable distribution option
- Modular architecture
- Robust error handling
- Automated tests

Prefer Rust-native libraries.

Use asynchronous or background processing where
appropriate so long operations do not freeze the UI.

Implement safe cancellation and recovery behavior.

Maintain clear separation between:

1. User interface
2. Business logic
3. Cryptography
4. Filesystem operations
5. Legacy compatibility
6. Platform-specific functionality

==================================================
PHASE 9 — MODERN GUI DESIGN
==================================================

Build a completely redesigned desktop interface.

Use a suitable Rust GUI framework.

Evaluate:
- egui / eframe
- Slint
- iced

Select the framework that best satisfies portability,
maintainability, appearance, and Windows compatibility.

Design requirements:

- Modern Windows 11 appearance
- Dark theme
- Light theme
- System-theme detection
- Clean typography
- Modern buttons and controls
- Responsive layout
- Drag-and-drop
- High-DPI support
- Accessible controls
- Clear progress indicators
- Intuitive navigation

Create distinct functional sections:

Dashboard
Encrypt / Decrypt
Password Generator
File Shredder
File Splitter / Merger
Hashing Tools
Random Generator
Decoy / Append Utilities
Settings

Prefer a clean, lightweight application.

Avoid unnecessarily large frameworks or dependencies.

Preserve the simplicity of the original Omziff.

Create initial UI screenshots or mockups when useful.

Implement the actual working interface rather than
stopping at design concepts.

==================================================
PHASE 10 — SECURITY AND QUALITY TESTING
==================================================

Perform comprehensive testing.

Required test categories:

1. Unit tests
2. Integration tests
3. Cryptographic known-answer tests
4. Encryption/decryption round-trip tests
5. Legacy format compatibility tests
6. File corruption tests
7. Wrong-password tests
8. Large-file tests
9. Empty-file tests
10. Unicode filename tests
11. Windows filesystem tests
12. Cancellation tests
13. Permission-denied tests
14. GUI functionality tests
15. Dependency vulnerability audits

Test files ranging from empty files to multi-gigabyte
files, subject to available storage and resources.

Run:

cargo fmt --check
cargo clippy
cargo test
cargo audit

Install necessary tooling when appropriate.

Add fuzz testing for:

- Encrypted-file parsers
- Legacy format parsers
- Archive metadata
- File splitting and merging

Prevent:

- Data corruption
- Accidental overwrites
- Partial decryption presented as success
- Secret leakage into logs
- Insecure temporary-file handling
- Unbounded memory consumption
- Unsafe path traversal

Test destructive features exclusively on disposable
test files in isolated directories.

Document unresolved vulnerabilities.

==================================================
PHASE 11 — BUILD AND PACKAGE
==================================================

Create a working Windows executable.

Produce:

1. Portable Windows x64 executable
2. ZIP distribution
3. Source repository
4. README
5. User documentation
6. Security documentation
7. Feature comparison
8. Test report
9. Build instructions

If practical, provide an optional installer.

Do not require installation for the portable version.

Do not claim the executable is digitally signed
unless a valid signing process has been performed.

Ensure the final application can run independently
of the development environment.

==================================================
PHASE 12 — FINAL COMPARISON
==================================================

Create a detailed comparison:

ORIGINAL OMZIFF vs OMZIFF MODERN

Compare:

- Encryption algorithms
- Cryptographic security
- Password generation
- File shredding
- File splitting
- Hashing
- Random-number generation
- Decoy generation
- File appending
- Legacy compatibility
- GUI
- Themes
- Windows compatibility
- Performance
- Executable size
- Memory consumption
- Portability
- Additional features

Identify:

- Features successfully reproduced
- Features improved
- Newly added functionality
- Unsupported legacy behavior
- Remaining technical limitations
- Potential future improvements

==================================================
EXECUTION REQUIREMENTS
==================================================

This is an autonomous end-to-end development task.

Do not finish after analysis.

Do not finish after producing a roadmap.

Do not finish after generating mockups.

Do not finish after creating empty Rust modules.

Proceed through implementation, integration,
testing, and packaging.

Use Git to preserve development milestones.

Maintain the following files:

TASKS.md
PROGRESS.md
ARCHITECTURE.md
FEATURE_MATRIX.md
SECURITY.md

Update project progress as work is completed.

Record meaningful technical decisions.

If one reverse-engineering method fails, investigate
alternative approaches.

If original source cannot be recovered, use
binary analysis, observed behavior, and documented
formats to build a new implementation.

Do not reproduce third-party proprietary assets or
code without appropriate rights.

Preserve interoperability wherever legally permitted.

Do not fabricate reverse-engineering results,
successful tests, or completed features.

If an essential capability cannot be implemented,
document the blocker and continue independent work.

Avoid unnecessary interruptions or clarification
requests when reasonable technical defaults exist.

Obtain approval when required by the environment
for sensitive system modifications.

Never perform destructive actions outside explicitly
designated test directories.

==================================================
DEFINITION OF DONE
==================================================

The project is complete when:

1. Omziff has been analyzed sufficiently to document
   its major functionality.

2. A functional Rust implementation exists.

3. The original feature set has been reproduced or
   clearly documented where reproduction is blocked.

4. Modern authenticated encryption works correctly.

5. File deletion limitations are accurately handled.

6. The GUI functions on Windows.

7. Dark and light themes are implemented.

8. The program builds successfully.

9. Automated tests pass.

10. A portable executable has been packaged.

11. Documentation explains compatibility limitations.

12. All deliverables are present in the project folder.

Begin immediately with acquisition and analysis.

Continue into implementation without waiting for
another prompt.

Your final response must identify actual completed
deliverables, test results, remaining limitations,
and the location of the Windows executable.