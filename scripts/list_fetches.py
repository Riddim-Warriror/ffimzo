#!/usr/bin/env python3
"""Summarize preserved curl records; never issues network requests."""
import pathlib, re
ROOT=pathlib.Path(__file__).resolve().parents[1]
E=ROOT/'docs/reverse_engineering/evidence'
print('Command: .venv/bin/python scripts/list_fetches.py')
for path in sorted(E.glob('*.txt')):
    t=path.read_text(errors='replace')
    if not t.startswith('UTC '):
        continue
    status=re.search(r'^http_code=(.*)$',t,re.M)
    effective=re.search(r'^effective_url=(.*)$',t,re.M)
    code=re.search(r'^exit_code=(.*)$',t,re.M)
    command=next(x for x in t.splitlines() if x.startswith('Command: '))
    print(path.name)
    print(command)
    print('curl_exit='+code[1]+' HTTP='+status[1]+' effective_url='+effective[1])
