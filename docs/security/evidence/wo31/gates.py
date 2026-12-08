#!/usr/bin/env python3
"""WO31 raw final-tree gates; fixtures and caches remain inside this repo."""
from pathlib import Path
import hashlib
import json
import os
import re
import shlex
import subprocess
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[4]
E = Path(__file__).resolve().parent
SCRATCH = ROOT / 'target/wo31-tmp'
SCRATCH.mkdir(exist_ok=True)
ENV = os.environ.copy()
ENV.update(PATH=f'{Path.home()}/.rustup/toolchains/stable-aarch64-unknown-linux-gnu/bin:' + ENV['PATH'], CARGO_HOME=str(ROOT/'target/wo24-cargo'), TMPDIR=str(SCRATCH), CARGO_BUILD_JOBS='2', CARGO_TERM_COLOR='never')
for key in ['RUSTC', 'RUSTC_WRAPPER', 'RUSTC_WORKSPACE_WRAPPER', 'PYTHONPATH']:
    ENV.pop(key, None)
results = {}

def run(name, args, cwd=ROOT):
    with (E / f'{name}.txt').open('w') as log:
        log.write('$ ' + shlex.join(map(str, args)) + '\n')
        log.flush()
        proc = subprocess.run(args, cwd=cwd, env=ENV, stdout=log, stderr=subprocess.STDOUT, timeout=1800)
        log.write(f'EXIT_CODE={proc.returncode}\n')
    print(f'{name}: EXIT_CODE={proc.returncode}', flush=True)
    results[name] = proc.returncode
    assert proc.returncode == 0, name

for name, args in [
    ('rustc-version', ['rustc','--version']),
    ('cargo-test', ['cargo','test','--workspace']),
    ('cargo-test-ignored', ['cargo','test','--workspace','--','--ignored','--test-threads=1']),
    ('cargo-fmt', ['cargo','fmt','--all','--','--check']),
    ('cargo-clippy', ['cargo','clippy','--workspace','--all-targets','--','-D','warnings']),
    ('cargo-build-release', ['cargo','build','--locked','--offline','--release','-p','omziff-cli']),
    ('cli-acceptance', ['bash','scripts/cli_acceptance.sh']),
    ('randbytes-help', ['target/release/omziff','randbytes','--help']),
]:
    run(name,args)
with tempfile.TemporaryDirectory(dir=SCRATCH, prefix='interop-') as directory:
    fixture = Path(directory)
    plain = fixture/'plain.bin'
    password = fixture/'password.txt'
    plain.write_bytes(os.urandom(300001))
    password.write_text('disposable-wo31-fixture\n')
    password.chmod(0o600)
    for cipher in ['aes256gcm','xchacha20poly1305']:
        encrypted = fixture/f'{cipher}.omziff'
        run(f'encrypt-{cipher}', ['target/release/omziff','encrypt',str(plain),'--cipher',cipher,'--chunk-size','65536','--password-file',str(password),'-o',str(encrypted)])
        run(f'interop-{cipher}', [str(ROOT/'.venv/bin/python'),'scripts/interop_check_python.py',str(encrypted),str(plain),str(password)])

name = 'omziff-0.1.0-x86_64-msvc-portable'
archive = ROOT/'dist'/f'{name}.zip'
run('unzip-list', ['unzip','-l',str(archive)])
run('unzip-test', ['unzip','-t',str(archive)])
run('dist-hashes', ['sha256sum','-c','SHA256SUMS'], ROOT/'dist')
run('zip-hash', ['sha256sum','-c','SHA256SUMS.zip'], ROOT/'dist')
exes = sorted((ROOT/'dist').glob('*.exe'))
for exe in exes:
    run(f'pe-{exe.name}', [str(ROOT/'.venv/bin/python'),'scripts/pe_signature_check.py',str(exe),'--json',str(E/f'pe-{exe.name}.json')])
    pe = json.loads((E/f'pe-{exe.name}.json').read_text())
    assert pe['pe']['machine'] == '0x8664' and pe['pe']['optional_header_magic'] == '0x20b'
    assert pe['pe']['subsystem'] == 3
    assert pe['security']['win_certificate_file_offset'] == 0
    assert pe['security']['certificate_table_size'] == 0
    assert b'randbytes' in exe.read_bytes()
with tempfile.TemporaryDirectory(dir=SCRATCH, prefix='extract-') as directory:
    with zipfile.ZipFile(archive) as z:
        expected = {f'{name}/{n}' for n in ['omziff-cli-x86_64-msvc.exe','omziff-gui-x86_64-msvc.exe','SHA256SUMS','README-PORTABLE.txt','LICENCE-NOTICE.txt']}
        assert set(z.namelist()) == expected and len(z.namelist()) == len(expected)
        assert z.testzip() is None
    run('unzip-extract', ['unzip','-q',str(archive),'-d',directory])
    extracted = Path(directory)/name
    run('extracted-hashes', ['sha256sum','-c','SHA256SUMS'], extracted)
    for exe in exes:
        if 'msvc' not in exe.name:
            continue
        other = extracted/exe.name
        assert other.read_bytes() == exe.read_bytes()
        run(f'pe-extracted-{exe.name}', [str(ROOT/'.venv/bin/python'),'scripts/pe_signature_check.py',str(other),'--json',str(E/f'pe-extracted-{exe.name}.json')])
        assert json.loads((E/f'pe-extracted-{exe.name}.json').read_text()) == json.loads((E/f'pe-{exe.name}.json').read_text())
    assert (extracted/'README-PORTABLE.txt').read_bytes() == (ROOT/'dist/README-PORTABLE.txt').read_bytes()

matches = re.findall(r'test result: ok\. (\d+) passed; (\d+) failed; (\d+) ignored;', (E/'cargo-test.txt').read_text())
counts = [sum(int(row[i]) for row in matches) for i in range(3)]
release = (ROOT/'target/release/omziff').read_bytes()
summary = dict(results=results, tests=dict(passed=counts[0], failed=counts[1], ignored=counts[2], targets=len(matches)), release=dict(size=len(release), sha256=hashlib.sha256(release).hexdigest()), helper_count=len(list((ROOT/'scripts').glob('*.py')))+len(list((ROOT/'scripts').glob('*.sh'))), zip_extract_identity='PASS')
(E/'summary.json').write_text(json.dumps(summary, indent=2)+'\n')
print(json.dumps(summary, indent=2))
print('WO31 ALL GATES PASS')
