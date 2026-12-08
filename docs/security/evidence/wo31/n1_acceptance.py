#!/usr/bin/env python3
"""WO31 N1 acceptance: run the WO30 repro against the fixed release CLI."""
from pathlib import Path
import hashlib
import os
import signal
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[4]
E = Path(__file__).resolve().parent
WORK = Path(tempfile.mkdtemp(prefix='n1-', dir=ROOT/'target/wo31-tmp'))
BIN = ROOT/'target/release/omziff'
lines = []

def say(message):
    lines.append(message)
    print(message, flush=True)

link = WORK/'existing-link'
link.symlink_to(WORK/'missing')
proc = subprocess.run([str(BIN),'randbytes','--bytes','32','-o',str(link)], capture_output=True, text=True)
say('(b) dangling symlink: exit=%d symlink_preserved=%s referent_created=%s' % (proc.returncode, link.is_symlink(), (WORK/'missing').exists()))
say('(b) stderr: ' + proc.stderr.strip().replace('\n',' '))
say('(b) directory entries: ' + repr(sorted(p.name for p in WORK.iterdir())))
assert proc.returncode == 1 and link.is_symlink()

target = WORK/'concurrent.bin'
child = subprocess.Popen([str(BIN),'randbytes','--bytes','16M','--hex','-o',str(target)], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
try:
    end = time.monotonic() + 20
    stopped = False
    while child.poll() is None and time.monotonic() < end:
        if list(WORK.glob('.concurrent.bin.omziff-rand-*')):
            os.kill(child.pid, signal.SIGSTOP)
            os.waitpid(child.pid, os.WUNTRACED)
            stopped = True
            break
    if not stopped:
        raise RuntimeError('no live temp write observed; rerun with a fresh fixture')
    target.write_bytes(b'created while randbytes writes its temporary file')
    before = hashlib.sha256(target.read_bytes()).hexdigest()
    os.kill(child.pid, signal.SIGCONT)
    out, err = child.communicate(timeout=120)
    after = hashlib.sha256(target.read_bytes()).hexdigest()
    say('(a) concurrent creator: exit=%d before=%s after=%s bytes=%d' % (child.returncode, before[:16], after[:16], target.stat().st_size))
    say('(a) stderr: ' + err.decode().strip().replace('\n',' '))
    say('(a) canary preserved: %s' % (before == after))
    assert child.returncode == 1 and before == after
finally:
    if child.poll() is None:
        child.kill(); child.wait()
say('WO31 N1 ACCEPTANCE: both WO30 clobber paths now refused with no data loss')
(E/'n1-acceptance.txt').write_text('\n'.join(lines) + '\n')
