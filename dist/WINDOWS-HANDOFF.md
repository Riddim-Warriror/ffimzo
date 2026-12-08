# Windows checklist — the two things only a Windows machine can settle

Everything left in this project waits on one thing: an authorised, **disposable**
Windows 10/11 x64 sandbox. There are exactly two jobs, and they are separate —
the first needs our artifacts, the second needs the *original* Omziff.

Do them in a throwaway VM you can delete afterwards.

---

## Job A — verify our binaries (5 minutes, low risk)

Our own code, cross-compiled from aarch64 Linux, **never executed anywhere**.

1. Unzip `dist/omziff-0.1.0-x86_64-msvc-portable.zip` into a folder.
2. PowerShell, in that folder:
   ```
   powershell -ExecutionPolicy Bypass -File verify-on-windows.ps1
   ```
   (The script is in the repo at `dist/verify-on-windows.ps1`; copy it next to the unzipped files.)
3. Paste back the whole output.

It checks: hash vs `SHA256SUMS`, that the CLI starts, round trips on **both** ciphers,
wrong-password and tamper rejection, `randbytes` behaviour (including the dangling-symlink
case that was a real defect on Linux), the shredding rails **in `--dry-run` only** (nothing is
deleted), and a 10-second GUI launch. It writes only to a scratch dir under `%TEMP%` and
needs no admin — except the symlink sub-check, which needs Developer Mode and is skipped otherwise.

What this would settle: whether the Windows build runs at all, whether the crypto round trip
holds on Windows, whether the delete rails behave, and what the GUI does. It does **not** make
the binary "supported" — no installer, unsigned, console subsystem, unverified GUI.

**Also please report by eye:** did a window render? Did the dark/light/system theme options
change it? Does the Utilities pane show the *Random bytes* section?

---

## Job B — generate legacy test vectors from the original Omziff (30 minutes, please isolate)

This is the only route to Phase 4. The original's encrypted files are the sole source of
evidence for seven unknowns: **cipher mode, IV derivation and where the IV lives, padding,
password→key conversion and which hash feeds it, salt handling, the `.omf`/`.oss` layout beyond
the 16-byte marker and the manifest line structure, and integrity verification.** No amount of
static analysis settles those; we have the constant tables and the format skeleton, not the
parameterisation.

Run the original **only** in a disposable VM with no network and no valuable data:

1. Copy `Omziff.exe` (in the repo's git-ignored `vendor/omziff/original/`, SHA-256
   `780305adc3193b8f9fd5a9fc80c960590577c09795d209b290d99324971923c7`) into the VM.
2. Create a small, known input file — and record its hash first:
   ```
   certutil -hashfile input.bin SHA256
   ```
   A few hundred bytes is enough; make it **non-repeating** (e.g. a text file with distinct lines).
3. For **each** cipher the app offers (Blowfish, CAST-128, IDEA, AES/Rijndael, Twofish,
   MISTY1, GOST — whatever its UI actually lists), encrypt `input.bin` with a **recorded**
   password, and keep the output. Record for every run:
   - the exact cipher name as shown in the UI,
   - the **exact** password (character for character, including case),
   - whether any "save passphrase", compression or file-appending option was on,
   - the output file's name, size and SHA-256.
4. Repeat one cipher **twice** with the *same* password and the same input. Two outputs from
   identical inputs are extremely informative: if they differ, a random IV/salt exists and
   where it is stored becomes measurable.
5. Also save: one output for a **wrong password** decryption attempt (does it fail cleanly?),
   and one **`.omf` "main file"** if the app offers that container mode.
6. One empty (0-byte) input and one 1-byte input, if the UI allows — padding behaviour is
   often visible only at the boundaries.
7. Paste back the table of runs plus the file hashes, and attach/collect the output files.

What we then do with it: derive the mode/IV/KDF/padding from known plaintext + known password,
write genuine test vectors, and only then implement legacy **decryption** — with vectors proving
it, rather than a guess dressed as compatibility. If the vectors contradict what we inferred,
that is a finding, not a failure — it would be the first honest correction of our own analysis.

**Do not** use the original on a machine with real files. It is an untrusted 2000s-era packed
binary with no code signature, and we have never run it — nobody has, in this project.
