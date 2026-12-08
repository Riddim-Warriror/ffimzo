#!/usr/bin/env python3
"""Fetch untrusted data only; record full HTTP headers and bounded bodies."""
import datetime, hashlib, json, pathlib, subprocess, sys
ROOT = pathlib.Path(__file__).resolve().parents[1]
E = ROOT / 'docs/reverse_engineering/evidence'
V = ROOT / 'vendor/omziff/research'
V.mkdir(parents=True, exist_ok=True)
label, url = sys.argv[1:3]
body, headers = V / (label + '.body'), V / (label + '.headers')
cmd = ['curl', '-L', '--max-time', '50', '--max-filesize', '20971520', '-A', 'Mozilla/5.0', '-D', str(headers), '-o', str(body), '-w', '\nhttp_code=%{http_code}\neffective_url=%{url_effective}\ncontent_type=%{content_type}\nsize_download=%{size_download}\n', url]
r = subprocess.run(cmd, capture_output=True, text=True)
raw = body.read_bytes() if body.exists() else b''
text = '\n'.join(['UTC ' + datetime.datetime.now(datetime.timezone.utc).isoformat(), 'Command: ' + repr(cmd), 'exit_code=' + str(r.returncode), r.stdout, r.stderr, 'HEADERS:', headers.read_text(errors='replace') if headers.exists() else '', 'sha256=' + hashlib.sha256(raw).hexdigest(), 'BODY (text only; binary preserved at ' + str(body.relative_to(ROOT)) + '):', raw.decode(errors='replace') if b'\0' not in raw[:1000] and not raw.startswith((b'PK', b'MZ')) else '[binary omitted]'])
(E / (label + '.txt')).write_text(text)
print(label, r.returncode, r.stdout, 'body=', body)
