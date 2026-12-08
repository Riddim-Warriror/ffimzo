# Disclaimer, risk notice and terms of use

**Read this before you run anything in this repository.**

ffimzo is free, open-source software published **as a work in progress**. It is
provided **as is**, without warranty of any kind, and **you use it entirely at
your own risk**. By building, running, copying or distributing it you accept the
terms below.

This file is a plain-language risk notice written by the maintainer. It is **not
legal advice**, and no wording here can guarantee any particular legal outcome —
it records the position the project takes so that nobody is surprised by it.

---

## 1. What this project is

ffimzo is an **independent rework of, and homage to, the 2009 Windows program
*Omziff*** — a small file encryption, password, hashing, splitting and shredding
utility. ffimzo reimplements that *feature set* from scratch in Rust with modern
cryptography, a command-line tool and a desktop GUI.

* It is **not** a fork, port, or continuation of Omziff.
* It contains **no Omziff source code, assets, icons, layouts or binaries**.
* It is **not affiliated with, authorised by, sponsored by or endorsed by** the
  authors or publishers of Omziff in any way.
* The name *Omziff* is used only to identify the original program this project
  pays tribute to, and to describe what it was inspired by. Any trademark or
  other right in that name belongs to its owner; this project claims none of it.
  ffimzo is not a trademark of the maintainer either.
* The container format implemented here is **ours** ("OMZIFF v1", named after its
  frozen magic). **No compatibility with Omziff's file formats is claimed or
  implied**, and none should be assumed. Legacy-format support is explicitly
  blocked and unsupported.

It is a personal, educational, open-source rework. It is **not** a commercial
product, not a supported product, and not finished.

## 2. Work in progress

The software is incomplete and changes without notice. Features may be missing,
half-built, broken, or removed. Interfaces may change between commits. There is no
release schedule, no stability promise, no deprecation policy and no support
obligation. **Do not rely on it for anything you cannot afford to lose.** If you
need dependable encryption software, use a mature, audited, widely deployed tool.

## 3. The big one: data loss

This software manipulates, overwrites and deletes files. **It can destroy your
data.** Specifically, and not exhaustively:

* **Lost passphrases cannot be recovered.** Encrypted output is encrypted. There
  is no backdoor, no recovery key, no escrow, no reset and no support channel that
  can decrypt it. If you forget the passphrase, or mistype it, the data is gone.
  This is the point of encryption, and it applies to you too.
* **`shred` is best-effort, not secure erasure.** On SSDs, flash storage, SD
  cards, copy-on-write filesystems, snapshotted or journalled filesystems,
  virtual machines, network storage and any backed-up location, overwriting a file
  may leave copies behind. No claim of physical destruction is made.
* **Split, append and decoy are convenience features**, not confidentiality
  features. A split is not encryption. Appending is not encryption. Decoy files
  are random filler: obfuscation, not a security control.
* Bugs can corrupt, truncate or delete the wrong file. Partial writes, interrupted
  operations, full disks, permission errors and crashes are all possible.
* **Back up your data before using this tool on it**, and keep the backup
  somewhere this tool cannot reach. Test your recovery on a copy first.

## 4. Privacy

As written today:

* ffimzo **does not connect to the network**. There is no telemetry, no analytics,
  no crash reporting, no update check, no account, no licence check, no key
  server and no cloud anything. It has no networking dependency in its build.
* It works only on files and text you give it, on the machine you run it on.
* The GUI may store local UI preferences (theme, window state, recent paths) on
  your own disk. Treat those files as yours to protect: they can reveal what you
  were working on.
* Anything you paste into the application (passphrases, mail text, keys) is in
  your clipboard and in your process memory. The tool does not protect you from a
  compromised machine, a keylogger, a screen recorder, a hostile clipboard
  manager, swap to unencrypted disk, or another process with the same user rights.
* This project has no server to leak, but it also cannot protect data you have
  already stored somewhere else.

If a future version ever adds networking, it will be documented and opt-in.

## 5. Security honesty

* **This code has not been independently audited or certified.** Its gates,
  review notes and evidence are attached to individual commits, not to a
  certification.
* Cryptographic primitives come from RustCrypto (AES-256-GCM,
  XChaCha20-Poly1305, Argon2id, SHA-2, BLAKE3). Using good primitives is not the
  same as proving this program composes them correctly.
* Some integrity records are **unkeyed** and therefore tamper-evident only to
  someone who does not recompute them.
* The PGP helper (when present) is a **local text encryptor/decryptor driven by
  keys you supply**. It is not an email client, it does not send mail, it does not
  look up or validate keys, and it cannot tell you that a key belongs to the
  person you think it does. Key trust, fingerprint verification and signature
  checking are **your** responsibility.
* No statement in this repository is a promise that data is safe, unrecoverable by
  an attacker, or compliant with any standard or regulation.
* **Do not use this software for life-critical, medical, safety, financial,
  legal-evidence or regulated-data purposes.**

## 6. Your responsibilities

You are responsible for:

* keeping backups and verifying them;
* choosing passphrases and storing them safely;
* verifying PGP fingerprints and key trust out of band before trusting output;
* making sure your use is lawful where you are;
* complying with cryptography export/import and use rules that apply to you;
* your own compliance obligations (GDPR, HIPAA, PCI, retention, etc.) — this
  project makes no compliance claim of any kind.

## 7. No warranty

The software is provided **"AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED**, including but not limited to the warranties of merchantability,
fitness for a particular purpose, title and non-infringement. The entire risk as
to the quality and performance of the software is with you. Should the software
prove defective, you assume the cost of all necessary servicing, repair or
correction, and of any lost or corrupted data.

## 8. Limitation of liability

To the maximum extent permitted by applicable law, the authors, maintainers and
contributors are **not liable for any claim, damages or other liability**, whether
in an action of contract, tort or otherwise, arising from, out of or in connection
with the software or its use, including without limitation: lost or corrupted
data, lost profits, business interruption, disclosure of confidential information,
failure to encrypt or decrypt, wrongful deletion, or any indirect, incidental,
special, exemplary or consequential damages.

Where liability cannot lawfully be excluded, it is limited to the greater of (a)
the amount you paid for the software, which is **zero**, or (b) the minimum
permitted by that law.

## 9. Assumption of risk and indemnity

You knowingly and voluntarily assume all risk of using this software. To the extent
permitted by law, you agree to indemnify and hold harmless the authors,
maintainers and contributors from any claim, demand, loss or expense (including
reasonable legal fees) arising from your use of the software, your violation of
these terms, or your violation of any law or third-party right.

## 10. Export and cryptography

This software contains encryption. Cryptography is regulated in some countries.
You are responsible for knowing and following the rules that apply to you,
including import, export, re-export and domestic-use restrictions. The maintainer
makes no representation that downloading, using or redistributing this software is
lawful in your jurisdiction.

## 11. No support, no advice

There is no support, no service level, no guaranteed response, and no professional
advice of any kind (legal, security, cryptographic or otherwise). Issues and pull
requests may be ignored, closed or declined. Nothing in this repository should be
read as advice to use this software for a particular purpose.

## 12. Licence

The source is licensed **MIT OR Apache-2.0** (see `LICENSE-MIT`, `LICENSE-APACHE`).
Those licences already contain their own warranty disclaimers and liability
limitations; this file adds the project-specific risk notice and does not replace
or narrow them. Third-party components and the embedded fonts are covered by their
own licences, listed in [`dist/LICENCE-NOTICE.txt`](dist/LICENCE-NOTICE.txt).
Contributions are accepted under the same dual licence.

If any part of this file is held unenforceable, the rest stays in force.
