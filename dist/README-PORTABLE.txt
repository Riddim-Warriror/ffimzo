omziff-modern — portable Windows archive (x86_64-pc-windows-msvc)
================================================================
version 0.1.0
archive: omziff-0.1.0-x86_64-msvc-portable.zip

WO31 refresh: rebuilt from the sources committed with the atomic randbytes fix.
The CLI has 11 subcommands including randbytes; the GUI includes Random bytes.
Both use no-replace publication unless force is selected. Source-file hashes
and cross-build logs are in docs/security/evidence/wo31/ in the repository.
SHA256SUMS inside this archive covers these newly built executables, not the
pre-randbytes WO25 artifacts. Windows runtime behaviour is still UNVERIFIED.


READ THIS FIRST
---------------
This archive is a PACKAGING ARTIFACT. It is not a compatibility claim, not a
release, and not something that has been tested on Windows. The two executables
inside were cross-compiled on Linux and have NEVER BEEN EXECUTED ANYWHERE. There
is no Windows host, no Wine and no Windows emulator behind this project, so every
statement about how these files behave when run on Windows is UNVERIFIED.

The six labels below are mandatory and each one was established by parsing the
image bytes (scripts/pe_signature_check.py), not by assumption. They apply to
every executable in this archive.


MANDATORY LABELLING
-------------------
1. CROSS-COMPILED ON aarch64 LINUX.
   Host: Raspberry Pi, aarch64, rustc/cargo 1.99.1. The MSVC target was produced
   with the LLVM-based `cargo-xwin` route. This is a cross-compile performed on
   Linux, not a native Windows build, and not a build produced on a Windows
   machine.

2. NEVER EXECUTED ON WINDOWS.
   Nothing in this archive has ever run. No Windows host, no Wine, no emulator.
   All Windows runtime behaviour is therefore unverified.

3. NOT CODE-SIGNED.
   The PE security data directory (index 4) was parsed directly from the bytes
   for both images: win_certificate_file_offset = 0 and certificate_table_size
   = 0, i.e. the security directory is 0/0 and the images embed NO Authenticode
   certificate table (WIN_CERTIFICATE). They are unsigned. This is a statement
   about an embedded signature only; it says nothing about any external catalog
   or overlay signing (there is none). Do not claim these files are digitally
   signed.

4. CONSOLE SUBSYSTEM.
   Both executables — INCLUDING the GUI binary — declare Subsystem = 3
   (IMAGE_SUBSYSTEM_WINDOWS_CUI, console) in the PE optional header. This is
   because `#![windows_subsystem = "windows"]` is set nowhere in
   crates/omziff-gui: the GUI binary is built as an ordinary console-subsystem
   Rust program. DO NOT describe omziff-gui-x86_64-msvc.exe as a GUI-subsystem
   executable — it is not one, and running it may show a console window.

5. NO INSTALLER.
   There is no installer, no MSI, no self-extracting bundle and no
   installation step. This ZIP is simply an archive of files — it does not
   install, register, or modify anything. Unpack it and delete it to remove
   every trace. It is not a signed or verified distribution.

6. WINDOWS BEHAVIOUR UNVERIFIED.
   The egui/eframe GUI has only ever been built and run on Linux/Wayland.
   Nothing about its Windows rendering, input, windowing backend, clipboard or
   native-dialog behaviour has been observed. The `cfg(windows)` code paths
   (the shred reparse/system-directory guards; the signals.rs fallback-temp
   handler, which compiles to a NO-OP off POSIX) are unbuilt-and-unrun or no-op
   on this target. The CLI's own behaviour on Windows is likewise unverified.


CONTENTS
--------
    omziff-cli-x86_64-msvc.exe   the command-line tool (11 subcommands)
    omziff-gui-x86_64-msvc.exe   the egui/eframe desktop app
    README-PORTABLE.txt          this file
    LICENCE-NOTICE.txt           clean-room / redistribution notice
    SHA256SUMS                   SHA-256 of the two executables above

The GUI binary is included only because it IS a console-subsystem PE (label 4),
so Windows will start it from a console without a subsystem mismatch. It is a
windowed application, not a console tool, and it is entirely unverified on
Windows. The CLI is the executable the brief's "portable Windows x64
executable" refers to.


RUNTIME DEPENDENCIES (from the PE import directory)
---------------------------------------------------
Neither file is a fully self-contained static binary. Parsed imports:

    omziff-cli-x86_64-msvc.exe
        VCRUNTIME140.dll, api-ms-win-crt-*.dll (Universal CRT: runtime, stdio,
        math, locale, heap, string), KERNEL32.dll, ntdll.dll,
        bcryptprimitives.dll, api-ms-win-core-synch-l1-2-0.dll
    omziff-gui-x86_64-msvc.exe
        the same runtime/UCRT imports plus user32.dll, GDI32.dll, ole32.dll,
        shell32.dll, advapi32.dll, OPENGL32.dll, uiautomationcore.dll,
        oleaut32.dll, imm32.dll, dwmapi.dll, uxtheme.dll, shlwapi.dll

Practical consequence, stated plainly: the MSVC images link the Visual C++
runtime dynamically and import VCRUNTIME140.dll. On a Windows installation
without the "Microsoft Visual C++ Redistributable for Visual Studio 2015-2022
(x64)" present, they may fail to start with a missing-DLL error. The Universal
CRT (api-ms-win-crt-*) is part of Windows 10 and later. "Portable" here means
"no installation required" — it does NOT mean the images are static or free of
external DLL dependencies. This has not been run to confirm; it is read from
the imported DLL names.


WHAT IS NOT CLAIMED
-------------------
- Not a Windows compatibility claim. A cross-compiled artifact EXISTING is not
  Windows compatibility: nothing has been executed and the GUI is unverified.
- Not a distribution. No installer, no signature, no release notes, no support.
- Not a security deliverable. These files have not been audited or run.

The Linux build in target/release/ is the platform this project is actually
verified on. See the repository README.md, SECURITY.md and PROGRESS.md.
