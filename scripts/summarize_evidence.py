#!/usr/bin/env python3
"""Aggregate static observations without executing target code."""
from collections import Counter
import hashlib, json, pathlib, re, struct
import pefile
ROOT=pathlib.Path(__file__).resolve().parents[1]
E=ROOT/'docs/reverse_engineering/evidence'
P=ROOT/'vendor/omziff/original/Omziff.exe'
b=P.read_bytes(); pe=pefile.PE(data=b)
rtext=(E/'32_resources.txt').read_text()
resources=json.loads(rtext[rtext.index('['):rtext.index('\nRESOURCE TYPES:')])
print('Command: .venv/bin/python scripts/summarize_evidence.py')
print('Resource leaves:',len(resources),'types:',dict(Counter(x['path'].split('/')[0] for x in resources)))
print('Unbacked resource leaves:',sum(not x['within_raw_section'] for x in resources))
print('RT_VERSION:',hasattr(pe,'VS_VERSIONINFO'),'; RT_MENU type present:',any(x['path'].startswith('4/') for x in resources))
print('AddressOfEntryPoint RVA:',hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint),'VA:',hex(pe.OPTIONAL_HEADER.ImageBase+pe.OPTIONAL_HEADER.AddressOfEntryPoint),'file offset:',hex(pe.get_offset_from_rva(pe.OPTIONAL_HEADER.AddressOfEntryPoint)))
print('Declared exports:',len(getattr(getattr(pe,'DIRECTORY_ENTRY_EXPORT',None),'symbols',[])))
imports=[i.name.decode() for d in pe.DIRECTORY_ENTRY_IMPORT for i in d.imports if i.name]
print('Import descriptor count:',len(pe.DIRECTORY_ENTRY_IMPORT),'import symbol entries:',len(imports),'unique DLLs:',sorted(set(d.dll.decode() for d in pe.DIRECTORY_ENTRY_IMPORT)))
print('RNG/CryptoAPI/CNG/network/persistence ASCII and UTF16LE byte searches (packed-file coverage only):')
terms=['CryptEncrypt','CryptDecrypt','CryptAcquireContextA','CryptAcquireContextW','CryptGenRandom','CryptDeriveKey','CryptHashData','SystemFunction036','RtlGenRandom','BCrypt','Rijndael','AES','Blowfish','Twofish','RC4','3DES','MD5','SHA','HAVAL','CBC','CFB','OFB','ECB','salt','nonce','password','RegSetValue','RegCreateKey','RunOnce','CurrentVersion\\Run','WinInet','InternetOpen','WinHttp','WS2_32','URLDownloadToFile','connect','ransom','bitcoin','vssadmin','powershell']
for term in terms:
    hits=[]
    for enc in ['ascii','utf-16le']:
        pat=term.encode(enc)
        for m in re.finditer(re.escape(pat),b,re.I): hits.append(f'{enc}@file:0x{m.start():x}')
    print(term, 'import='+str(term in imports), 'raw_hits='+repr(hits))
print('WARNING: short matches in compressed bytes are not meaningful crypto evidence.')
print('LiberKey INI (packaging artifact, not in original ZIP):')
print((ROOT/'vendor/omziff/liberkey/Omziff/App/Omziff/Omziff.ini').read_text(errors='replace'))
tree=json.loads((ROOT/'vendor/omziff/research/41_dcp_tree.body').read_text())
print('DCPcrypt tree:',tree['sha'],'truncated:',tree.get('truncated'))
for ent in tree['tree']:
    if ent['path'].startswith('Demos/') or 'license' in ent['path'].lower():
        print(ent['path'], ent['sha'])
# Verify immutable bodies against their Git tree blob identifiers.
for remote,label in [('Readme.txt','42_dcp_readme'),('DCPcrypt2.pas','43_dcp_core')]:
    raw=(ROOT/'vendor/omziff/research'/f'{label}.body').read_bytes()
    blob=hashlib.sha1(b'blob '+str(len(raw)).encode()+b'\0'+raw).hexdigest()
    expected=next(e['sha'] for e in tree['tree'] if e['path']==remote)
    print('DCP mirror Git blob',remote,blob,'expected',expected,'MATCH',blob==expected)
    assert blob==expected
print('All aggregation assertions passed')
