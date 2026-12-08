# Formats and feature evidence (Phase 2)

Evidence: [64_dfm_main_form.txt](evidence/64_dfm_main_form.txt) (recovered DFM form tree),
[65_split_join_code.txt](evidence/65_split_join_code.txt) (split/join code + string xrefs),
[63_feature_strings.txt](evidence/63_feature_strings.txt) (curated strings),
[67_config_ini.txt](evidence/67_config_ini.txt) (config INI + DFM match),
[66_packageinfo_units.txt](evidence/66_packageinfo_units.txt) (linked units),
[62_crypto_identification.txt](evidence/62_crypto_identification.txt) (cipher tables).
Raw inputs: `vendor/omziff/analysis/{dfm_main,dfm_props,rt_strings,findings}.json`, `split_join_code.txt`, `unit1_string_refs.txt`.

All strings are cited as VA in the unpacked image (image base `0x400000`, offset == RVA).

## 1. The `.oss` / `.omf` split-join format

`.oss`/`.omf` are the **file-splitting** format. They are **not** the encrypted-file
format — the readme keeps them separate and Phase 1 explicitly warned against conflating
them ([01_static_analysis.md](01_static_analysis.md)). The relevant code is `Unit1`
(VA range `0x4E4000–0x4E9000`); the split/join handler spans VA `0x4E73A0–0x4E7893`.

### 1.1 The `.omf` "Omziff Main File" — writer (recovered)

The split path builds a **`TStringList`** (class ref `0x419e44`, resolved class name
`TStringList`) and saves it with the `.omf` extension (`0x4e79f4`). The lines it writes, in
order:

| line | content | source VA |
| --- | --- | --- |
| 0 | `Omziff Main File` | `0x4e7964` |
| 1 | `Do not modify or loose this file!!!` | `0x4e7980` |
| 2 | `You need this file to rejoin split files with .oss extension!!!` | `0x4e79ac` |
| 3 | `ExtractFileName(<input file>)` | computed |
| 4 | part count, as decimal text | computed |

So **the `.omf` is a plain-text, 5-line file**, not a binary header
(`split_join_code.txt` at VA `0x4e7525`–`0x4e75AE`: create `TStringList`, `Clear`, five
`Add`s, then `SaveToFile(<input>.omf)`).

> **Correction to the work order.** The work order (and
> [04_orchestrator_verification.md](04_orchestrator_verification.md) §"What this does NOT
> establish") states the `.omf` writer path is unrecovered and "referenced once, on the
> read path". The recovered code above shows the **writer is present** in evidence 65.
> What is referenced exactly once is the **upper-case** marker constant
> `OMZIFF MAIN FILE` (`0x4e7a18`) on the *read* path; the *writer* emits the title-case
> literal `Omziff Main File` (`0x4e7964`). Only the writer's exact on-disk bytes at run
> time are unverified (no execution), not the code path.

### 1.2 The rejoin read path

The rejoin branch loads the `.omf` into a `TStringList`, then
(`split_join_code.txt` VA `0x4e75E5`–`0x4e76C0`):

1. `LoadFromFile(<.omf>)` (`[vtable+0x68]`).
2. Require `Count >= 5`; otherwise show `File corrupted.` (`0x4e7a34`).
3. Compare the **first line** against the 16-byte marker `OMZIFF MAIN FILE`
   (`0x4e7a18`); on mismatch → `File corrupted.`
4. Read two further fields from the list — the constants **3** and **4** are passed as the
   *index* argument of the list's string accessor (VA `0x4e7673` and `0x4e76a9`) — i.e.
   lines 3 and 4 of the `.omf`. Line 3 supplies the original file name; line 4 is parsed to
   an integer and used as the **part count**.
5. Loop `i = 1 .. count`: open part file `<base><i>.oss`, read it, append it to the output
   stream, update a progress bar.

**The 16-byte marker.** `OMZIFF MAIN FILE` is exactly 16 bytes, at VA `0x4e7a18`,
immediately followed by the error string `File corrupted.` at `0x4e7a34`. The writer emits
`Omziff Main File` (title case) while the reader's constant is upper case; the compare
helper is `0x404b84`, so the check is almost certainly case-insensitive (medium confidence).

> **Correction to the work order.** The work order describes "the 3-byte and 4-byte reads
> that follow" the marker. The disassembly shows the constants `3` and `4` being passed as
> the *index* of a `TStringList` string accessor (`call [vtable+0xc]`), not as byte counts.
> The object is a `TStringList` (class ref `0x419e44` → VMT `0x419e90`, class name
> `TStringList`); its accessor at `vtable+0xc` bounds-checks the index against the list's
> `Count` field (`+0x14`) and returns a string. The splitter's mirror-image writer adds
> exactly five lines whose 3rd is the original file name and 4th is the part count, which
> confirms the indices. **These are line indices, not byte reads.**

### 1.3 Part files (`.oss`)

* Extension literal `.oss` at VA `0x4e7954`; the `.omf` extension literal `.omf` at
  `0x4e79f4`.
* Parts are opened with the **`TFileStream`** class (class ref `0x41a044`).
* The split loop reads the input in `FileSegmentSize_KB × 1024` chunks (the UI stores KB —
  `shl eax, 0xa` at VA `0x4e73FB`) and writes each chunk to a part file; the rejoin loop
  reverses this.
* The part-file name is composed from the base name, the 1-based index and `.oss` (the
  literals `.` at `0x4e7948` and `.oss` at `0x4e7954` are used in the composition). The
  exact separator/format is **medium confidence**.

### 1.4 Unestablished in the `.oss`/`.omf` format

* No checksum, length or per-part metadata field was recovered beyond the `.omf` line set;
  whether any exists is **unestablished**.
* The `.oss` part payload is a raw byte split (no per-part header recovered); this is a
  **medium** reading, not proven by execution.
* The `.omf`/`.oss` layout is **not** the encrypted-file format and says nothing about
  ciphertext structure, IVs or keys.

## 2. Config INI (`[settings]`) — geometry match and its confidence split

The LiberKey repack ships an `Omziff.ini`; the **original ZIP contains no INI**
([67_config_ini.txt](evidence/67_config_ini.txt)):

```
[settings]
Left=270
Top=188
Width=543
Height=335
State=0
```

DFM evidence: the main form `TForm1` has `Left=192, Top=103, Width=543, Height=335`
(design-time) and carries a **`TPJWdwState`** component (`PJWdwState1`) with
`Section='settings'` and `AutoSaveRestore=true`. The strings `IniFilename` (`0x4b7b83`),
`IniFileName` (`0x4b7ca3`) and `settings` (`0x5232f3`) appear in the image, and the
`PJWdwState` unit's build path is present (`0x4b7da8`). `TPJWdwState` is a third-party
window-state component that saves/restores a form's position to an INI section.

**Confidence split (as previously noted, kept honest):**

* **High** — the repack INI's `[settings]` keys `Left/Top/Width/Height/State` correspond to
  the `TPJWdwState` `Section='settings'` and the form's geometry keys; `Width`/`Height`
  match the DFM exactly (543/335) while `Left`/`Top` differ (192/103 design-time vs
  270/188 saved), which is exactly what a *saved runtime window position* looks like.
* **Medium** — that the application itself reads/writes *this* INI file. The component is
  present and configured and the relevant Win32 APIs (`WritePrivateProfileStringA`,
  `GetPrivateProfileStringA`, `TIniFile`) are used, but no execution confirms the file
  name/location, and the original distribution ships no INI.

## 3. The second DFM blob at file offset `0xE95C8`

A second `TPF0` (Delphi binary-DFM) signature exists at RVA `0xE95C8` in `DATA`
(VA `0x4E95C8`), distinct from the main-form resource DFM at RVA `0x11BC78`. It does
**not** parse to a form: the byte after `TPF0` is `0x00` (an empty top-level class name),
which terminates the object immediately; it is followed by eight `0x00` bytes and the ASCII
run `0123456789AB`. It is a **signature-only stub** — a template placeholder, or non-form
data that merely begins with `TPF0`. No form object, property or caption is recoverable
from it. (Contrast: the resource DFM at `0x11BC78` parses to its **exact** declared length,
`48197/48197` bytes — [64_dfm_main_form.txt](evidence/64_dfm_main_form.txt).)

## 4. Feature evidence from the recovered DFM

The main form is a 7-tab `TPageControl` ([64_dfm_main_form.txt](evidence/64_dfm_main_form.txt)):

| tab | recovered controls (highlights) |
| --- | --- |
| `TabEncrypt` | `CAlgorithmCBx` (csDropDownList, Sorted), `CInFileBox`, `COutFileBox`, `CPassphraseBox` ("Enter Passphrase/Password (optional)"), `CEncryptBtn '&Encrypt'`, `CDecryptBtn '&Decrypt'`, `CheckBox1 'Show password'` |
| `TabGenerator` | `SpinEdit1` (MinValue 3, MaxValue 20), `RPasswBtn '&Generate'`, `JvXPButton1 '&Reverse'`, `CopyBtn '&Copy'`, `SaveBtn`, radio group `Numbers && Letters / Only Numbers / Only Letters` |
| `TabShred` | `ListView1`, `SpinEdit2` (MinValue 2, MaxValue 25), `Button1 '&Shred!'`, `StatusBar1` |
| `TabHelp` | `JvLinkLabel1` holding the whole ABOUT/ENCRYPTION/PASSWORD/SHREDDER/SPLITTER/APPEND/DECOY help text |
| `TabUtils` | `RandomEdit` + `SecureRandomBtn '&Create'` (random bytes), `DecoyEdit` + `BtnDecoy '&Create!'`, `JvFilenameEdit1/2` + `Button3 '&Go!'` (append) |
| `TabSplit` | `FSEdit`, `FSRadioGroup1` Options `Split File / Rejoin Files`, `FileSplitBtn 'Go'`, `FSProgressBar1`, `FSLabel2 'File Segment Size:'`, `FSLabel3 'KB'` |
| `TabHash` | `HInFileBox`, `HAlgorithmCBx`, `HOutputBox`, `HHashBtn '&Hash'`, `JvXPButton2 '&Copy'` |

Components: ten `TDCP_*` cipher/hash instances (see
[06_crypto_identification.md](06_crypto_identification.md)); dialogs `OpenDlg`,
`OpenDialog1` (multi-select), `SaveDialog1` (`Text Files (*.txt)|*.txt`), `SaveDlg`,
`FSOpenDialog1`, `JvRunDialog1`; menus `PopupMenu1` (Add Files / Remove Files / Show Error
Messages / Empty & Open Recycle Bin) and `JvPopupMenu1` (View/Empty/Save Clipboard, Launch
File, Command Prompt); `TXPManifest`; `TImageList imlWinXPBar`; `TPJWdwState`.

Feature/format strings of interest (`[63](evidence/63_feature_strings.txt)`): the encryption
success banner `Success! file encrypted… was encrypted with the … algorithm`
(`0x4e58f8`/`0x4e5958`/`0x4e5978`); `Incorrect passphrase` (`0x4e5e94`) and `File decrypted`
(`0x4e5eb4`); shredding `Once a file is shredded, it is unrecoverable! Do you wish to
continue?` (`0x4e6ad0`) and `Number of Shreds:` (`0x51e1ae`); the filter strings
`Omziff Main File (*.omf)|*.omf` (`0x4e7344`) and `%Omziff Main File|*.omf|Exe File|*.exe`
(`0x52762f`); and the build/provenance strings (see below).

## 5. Feature strings inventory

`analysis/findings.json` / [63_feature_strings.txt](evidence/63_feature_strings.txt) — 8907
printable runs total (ASCII ≥5 and UTF-16LE ≥5), curated into:

| category | count |
| --- | --- |
| file_extension | 132 |
| ini_or_registry | 15 |
| error_message | 157 |
| algorithm_name | 131 |
| hash_or_digest | 19 |
| split_join | 30 |
| shred | 46 |
| decoy_append | 18 |
| magic_or_marker | 25 |

Note: the application's **own** UI text is *not* in the `RT_STRING` resource. The 31
`RT_STRING` blocks (IDs 4066–4096) hold only VCL framework strings; the app's UI text lives
in the DFM captions (above) and in Delphi string constants in `CODE`/`DATA` (e.g. the
`TabHelp` HTML at `0x51e45a`, the success banner at `0x4e58f8`).

### Provenance strings (binary-internal v3.3 evidence)

* Delphi build path `C:\Documents and Settings\kenny\My Documents\APROJECTS\Dev\Omziff\
  Omziff v3.3\Unit1.pas` at VA `0x4e7bd8` (also `0x4e7de0`, `0x4e7f38`). This is
  **binary-internal v3.3 evidence** — Phase 1 could not confirm a version from the binary
  (no `RT_VERSION`); the build user `kenny` is consistent with the Phase 1 licence holder
  "Kenny Heimbuch".
* `omziff v3.3` (`0x4e846c`) and `http://www.xtort.net ~ K. Heimbuch ...big thanks: David
  Barton, JEDI VCL` (`0x4e8420`).
* Third-party framework build paths are also present: `…\delphi7\components\pjwdwstate\
  PJWdwState.pas` (`0x4b7da8`) and many `$URL: …/jcl/…` and `…/jvcl/…` source tags.
