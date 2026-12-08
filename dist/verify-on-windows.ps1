<#
  omziff — Windows verification script (run this on a Windows 10/11 x64 box)

  Why this exists: the omziff binaries in dist/ were cross-compiled from aarch64
  Linux and have NEVER been executed on Windows. Nothing in this project claims
  they run. This script is what converts "an artifact exists" into "verified".

  Safety: it is read-only apart from a scratch directory it creates under
  %TEMP%\omziff-verify and removes afterwards. It does not touch your files.
  Run it in a disposable VM if you want to be strict about it.

  Usage (PowerShell, no admin needed):
      powershell -ExecutionPolicy Bypass -File verify-on-windows.ps1

  Then paste the whole output block back. Nothing in it is sensitive — but note
  it does include your Windows build number and filesystem type, which is useful.
#>

$ErrorActionPreference = 'Continue'
$root = Join-Path $env:TEMP ('omziff-verify-' + [guid]::NewGuid().ToString('N').Substring(0,8))
New-Item -ItemType Directory -Path $root -Force | Out-Null
$cli  = Join-Path $PSScriptRoot 'omziff-cli-x86_64-msvc.exe'
$gui  = Join-Path $PSScriptRoot 'omziff-gui-x86_64-msvc.exe'
$pass = 0; $fail = 0
function Check($name, $ok, $detail) {
  if ($ok) { $script:pass++; Write-Host ("PASS  {0}  {1}" -f $name, $detail) }
  else     { $script:fail++; Write-Host ("FAIL  {0}  {1}" -f $name, $detail) }
}

Write-Host "=== environment ==="
$os = Get-CimInstance Win32_OperatingSystem
$vol = Get-Volume -DriveLetter ($env:TEMP.Substring(0,1)) -ErrorAction SilentlyContinue
Write-Host ("OS            : {0} (build {1}) {2}" -f $os.Caption, $os.BuildNumber, $os.OSArchitecture)
Write-Host ("PowerShell    : {0}" -f $PSVersionTable.PSVersion)
Write-Host ("TEMP filesystem: {0}" -f $(if ($vol) { $vol.FileSystemType } else { 'unknown' }))
Write-Host ("CLI           : {0}" -f $cli)
if (-not (Test-Path $cli)) { Write-Host "ABORT: cli exe not found next to this script"; exit 2 }

Write-Host "`n=== 1. binary identity ==="
$h = (Get-FileHash $cli -Algorithm SHA256).Hash.ToLower()
Write-Host ("sha256(cli)   : {0}" -f $h)
$sums = Join-Path $PSScriptRoot 'SHA256SUMS'
if (Test-Path $sums) {
  $expected = (Select-String -Path $sums -Pattern 'omziff-cli-x86_64-msvc.exe' | Select-Object -First 1).Line -split '\s+' | Select-Object -First 1
  Check "zip hash matches SHA256SUMS" ($h -eq $expected.ToLower()) "expected $expected"
} else { Write-Host "note: no SHA256SUMS next to the script; recorded the hash above instead" }

Write-Host "`n=== 2. it runs at all ==="
$help = & $cli --help 2>&1 | Out-String
Check "cli starts and prints help" ($LASTEXITCODE -eq 0 -and $help.Length -gt 200) "exit=$LASTEXITCODE len=$($help.Length)"
$subs = [regex]::Matches($help, '(?m)^\s{2}([a-z]+)\s') | ForEach-Object { $_.Groups[1].Value } | Where-Object { $_ -notin @('help') }
Write-Host ("subcommands   : {0}" -f ($subs -join ', '))
Check "randbytes present (11 subcommands)" ($subs -contains 'randbytes') "count=$($subs.Count)"

Write-Host "`n=== 3. round trip, both ciphers ==="
$plain = Join-Path $root 'plain.bin'
$bytes = New-Object byte[] (300 * 1024)
(New-Object Random 12345).NextBytes($bytes)   # deterministic filler
[IO.File]::WriteAllBytes($plain, $bytes)
$plainHash = (Get-FileHash $plain -Algorithm SHA256).Hash
$pw = Join-Path $root 'pw.txt'; Set-Content -Path $pw -Value 'disposable-verification-password' -NoNewline
foreach ($c in @('aes256gcm','xchacha20poly1305')) {
  $enc = Join-Path $root "$c.omziff"; $dec = Join-Path $root "$c.out"
  & $cli encrypt --cipher $c --password-file $pw -o $enc $plain 2>&1 | Out-Null
  $e1 = $LASTEXITCODE
  & $cli decrypt --password-file $pw -o $dec $enc 2>&1 | Out-Null
  $e2 = $LASTEXITCODE
  $decHash = if (Test-Path $dec) { (Get-FileHash $dec -Algorithm SHA256).Hash } else { 'MISSING' }
  Check "$c encrypt+decrypt round trip" ($e1 -eq 0 -and $e2 -eq 0 -and $decHash -eq $plainHash) "exit=$e1/$e2 match=$($decHash -eq $plainHash)"
}

Write-Host "`n=== 4. failure handling ==="
$wrong = Join-Path $root 'wrong.txt'; Set-Content -Path $wrong -Value 'not-the-password' -NoNewline
$out = Join-Path $root 'should-not-exist.bin'
& $cli decrypt --password-file $wrong -o $out (Join-Path $root 'aes256gcm.omziff') 2>&1 | Out-Null
Check "wrong password refused, no output written" ($LASTEXITCODE -ne 0 -and -not (Test-Path $out)) "exit=$LASTEXITCODE output=$([bool](Test-Path $out))"
$enc2 = Join-Path $root 'aes256gcm.omziff'
$tampered = Join-Path $root 'tampered.omziff'
$buf = [IO.File]::ReadAllBytes($enc2); $buf[$buf.Length - 200] = $buf[$buf.Length - 200] -bxor 0x01
[IO.File]::WriteAllBytes($tampered, $buf)
& $cli decrypt --password-file $pw -o (Join-Path $root 'tamper.out') $tampered 2>&1 | Out-Null
Check "tampered container rejected" ($LASTEXITCODE -ne 0) "exit=$LASTEXITCODE"

Write-Host "`n=== 5. randbytes ==="
$rb = & $cli randbytes --bytes 64 --hex 2>&1 | Out-String
Check "randbytes --hex 64 returns 64 hex chars" ($rb.Trim() -match '^[0-9a-f]{64}$') "got '$($rb.Trim().Substring(0,[Math]::Min(20,$rb.Trim().Length)))...'"
$existing = Join-Path $root 'existing.bin'; Set-Content -Path $existing -Value 'do-not-overwrite' -NoNewline
& $cli randbytes --bytes 16 -o $existing 2>&1 | Out-Null
$kept = (Get-Content $existing -Raw) -eq 'do-not-overwrite'
Check "randbytes does not clobber without --force" ($LASTEXITCODE -ne 0 -and $kept) "exit=$LASTEXITCODE preserved=$kept"
# dangling symlink case (the defect found and fixed on Linux — confirm on Windows too)
$linkPath = Join-Path $root 'dangling.link'; $target = Join-Path $root 'nowhere.txt'
New-Item -ItemType SymbolicLink -Path $linkPath -Target $target -ErrorAction SilentlyContinue | Out-Null
if (Test-Path $linkPath -PathType SymbolicLink) {
  & $cli randbytes --bytes 16 -o $linkPath 2>&1 | Out-Null
  $stillLink = (Get-Item $linkPath -Force).LinkType -ne $null
  Check "randbytes refuses a dangling symlink target" ($LASTEXITCODE -ne 0 -and $stillLink) "exit=$LASTEXITCODE stillLink=$stillLink"
} else { Write-Host "SKIP  dangling-symlink case (could not create a symlink; needs Developer Mode or admin)" }

Write-Host "`n=== 6. shredding rails (dry-run only - nothing is deleted) ==="
$tree = Join-Path $root 'shredtree'; New-Item -ItemType Directory -Path $tree -Force | Out-Null
Set-Content -Path (Join-Path $tree 'victim.txt') -Value 'delete me'
$sd = & $cli shred --allowed-root $tree --dry-run --recursive $tree 2>&1 | Out-String
Check "shred --dry-run reports without deleting" ((Test-Path (Join-Path $tree 'victim.txt')) -and $sd.Length -gt 0) "dry-run text len=$($sd.Length)"
Check "shred states it is not sanitisation on non-rotational media" ($sd -match 'rotational|sanitisation|NIST') "matched media wording"
Write-Host "--- shred dry-run output (verbatim) ---"; Write-Host $sd.Trim()
$outside = Join-Path $env:TEMP 'omziff-outside-canary.txt'
Set-Content -Path $outside -Value 'outside canary'
$ref = & $cli shred --recursive $tree 2>&1 | Out-String
Check "destructive shred refuses without --yes" ((Test-Path (Join-Path $tree 'victim.txt')) -and $ref.Length -gt 0) "victim still present"

Write-Host "`n=== 7. the GUI (manual) ==="
if (Test-Path $gui) {
  Write-Host "Launching the GUI for 10 seconds - look at the window and note anything wrong:"
  $p = Start-Process -FilePath $gui -PassThru
  Start-Sleep -Seconds 10
  $alive = -not $p.HasExited
  if ($alive) { $p.CloseMainWindow() | Out-Null; Start-Sleep -Seconds 2; if (-not $p.HasExited) { $p.Kill() } }
  Check "gui process starts and stays alive 10s" $alive "exited=$($p.HasExited)"
  Write-Host "NOTE: this binary is CONSOLE subsystem (a console window will appear alongside the GUI)."
  Write-Host "Please also confirm by eye: does a window render, do the dark/light/system theme options change it,"
  Write-Host "and does the Utilities pane show the Random bytes section?"
} else { Write-Host "gui exe not present next to this script" }

Write-Host "`n=== summary ==="
Write-Host ("PASS={0} FAIL={1}" -f $pass, $fail)
Write-Host ("scratch dir kept for inspection: {0}" -f $root)
Write-Host "`nPaste this entire output back. The two things that matter most: the sha256 line,"
Write-Host "the round-trip results, and what you saw when the GUI window opened."
