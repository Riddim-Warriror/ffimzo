#!/usr/bin/env python3
"""Read-only static PE inspection; never loads or executes Windows code."""
import datetime, hashlib, json, pathlib, re, struct, sys
import pefile
ROOT = pathlib.Path(__file__).resolve().parents[1]
E = ROOT / 'docs/reverse_engineering/evidence'
P = ROOT / (sys.argv[1] if len(sys.argv)>1 else 'vendor/omziff/liberkey/Omziff/App/Omziff/Omziff.exe')
b = P.read_bytes()
p = pefile.PE(data=b)
def save(name, text):
    (E / name).write_text('Command: .venv/bin/python scripts/inspect_static.py ' + str(P.relative_to(ROOT)) + '\n' + text)
def loc(off):
    try:
        rva=p.get_rva_from_offset(off)
        return f'file=0x{off:x} RVA=0x{rva:x} VA=0x{p.OPTIONAL_HEADER.ImageBase+rva:x}'
    except Exception:
        return f'file=0x{off:x} RVA=unmapped'
save('27_pe_headers.txt', p.dump_info())
sec=[]
for s in p.sections:
    sec.append({'name':s.Name.rstrip(b'\0').decode(errors='replace'),'rva':hex(s.VirtualAddress),'virtual_size':s.Misc_VirtualSize,'raw_offset':hex(s.PointerToRawData),'raw_size':s.SizeOfRawData,'characteristics':hex(s.Characteristics),'entropy':s.get_entropy()})
save('28_sections.txt', json.dumps(sec,indent=2))
imp=[]
for kind in ['DIRECTORY_ENTRY_IMPORT','DIRECTORY_ENTRY_DELAY_IMPORT']:
    imp.append(kind)
    for dll in getattr(p,kind,[]):
        imp.append(dll.dll.decode(errors='replace'))
        imp.extend(f'  IAT_VA=0x{i.address:x} {i.name.decode(errors="replace") if i.name else "ordinal="+str(i.ordinal)}' for i in dll.imports)
imp.append('EXPORTS')
imp.extend(str(x) for x in getattr(getattr(p,'DIRECTORY_ENTRY_EXPORT',None),'symbols',[]))
save('29_imports_exports.txt','\n'.join(imp))
strings=[]
for encoding,pattern in [('ascii',rb'[\x20-\x7e]{4,}'),('utf-16le',rb'(?:[\x20-\x7e]\x00){4,}')]:
    for m in re.finditer(pattern,b):
        strings.append((m.start(),encoding,m.group().decode(encoding)))
strings.sort()
save('30_strings.txt','\n'.join(f'{loc(o)} [{e}] {s}' for o,e,s in strings))
pat=re.compile(r'crypt|cipher|blowfish|cast128|gost|idea|misty|rijndael|aes|twofish|rc4|3des|des|md[245]|sha|haval|tiger|ripemd|cbc|cfb|ofb|ecb|nonce|salt|password|random|seed|iv\b|key\b|padding|omziff|shred|split|merge|append|decoy|hash|error|invalid|copyright|license|delphi|borland|upx|http|ftp|socket|internet|regset|regcreate|runonce|currentversion\\run|ransom|bitcoin|vssadmin|powershell', re.I)
save('31_relevant_strings.txt','\n'.join(f'{loc(o)} [{e}] {s}' for o,e,s in strings if pat.search(s)))
resources=[]
def walk(d,path):
    for entry in d.entries:
        key=str(entry.name) if entry.name is not None else str(entry.id)
        new=path+[key]
        if hasattr(entry,'directory'): walk(entry.directory,new)
        if hasattr(entry,'data'):
            r=entry.data.struct
            raw=p.get_data(r.OffsetToData,r.Size)
            section=p.get_section_by_rva(r.OffsetToData)
            backed=section is not None and r.OffsetToData+r.Size <= section.VirtualAddress+section.SizeOfRawData
            resources.append({'path':'/'.join(new),'rva':hex(r.OffsetToData),'calculated_file_offset_NOT_valid_unless_backed':hex(p.get_offset_from_rva(r.OffsetToData)),'declared_size':r.Size,'returned_size':len(raw),'within_raw_section':backed,'codepage':r.CodePage,'returned_bytes_sha256_NOT_unpacked_resource_hash':hashlib.sha256(raw).hexdigest(),'first_32_hex':raw[:32].hex()})
            if new[0]=='24' and backed:
                save('47_embedded_manifest.txt',f'Resource {new}, RVA=0x{r.OffsetToData:x}\n'+raw.decode(errors='replace'))
if hasattr(p,'DIRECTORY_ENTRY_RESOURCE'): walk(p.DIRECTORY_ENTRY_RESOURCE,[])
save('32_resources.txt',json.dumps(resources,indent=2)+'\nRESOURCE TYPES: '+repr(pefile.RESOURCE_TYPE))
# Manual PE certificate table check, independent of pefile parsing.
nt=struct.unpack_from('<I',b,0x3c)[0]
opt=nt+24
magic=struct.unpack_from('<H',b,opt)[0]
data_base=opt+(96 if magic==0x10b else 112)
cert_off,cert_size=struct.unpack_from('<II',b,data_base+8*4)
manual={'e_lfanew':hex(nt),'optional_magic':hex(magic),'security_directory_file_offset':hex(data_base+32),'certificate_file_offset':cert_off,'certificate_size':cert_size,'certificate_table_absent':cert_off==0 and cert_size==0,'note':'Zero directory establishes no embedded Authenticode certificate table, not trustworthiness or absence of external catalog signing.','timestamp_raw':p.FILE_HEADER.TimeDateStamp,'timestamp_utc':datetime.datetime.fromtimestamp(p.FILE_HEADER.TimeDateStamp,datetime.timezone.utc).isoformat(),'linker_version':f'{p.OPTIONAL_HEADER.MajorLinkerVersion}.{p.OPTIONAL_HEADER.MinorLinkerVersion}','overlay_start':p.get_overlay_data_start_offset(),'rich_header':str(p.RICH_HEADER),'parse_warnings':p.get_warnings()}
save('33_manual_signature.txt',json.dumps(manual,indent=2))
# Exact byte-pattern candidates; not algorithm call-site attribution.
patterns={
 'AES forward S-box first 16 bytes':bytes.fromhex('637c777bf26b6fc53001672bfed7ab76'),
 'AES inverse S-box first 16 bytes':bytes.fromhex('52096ad53036a538bf40a39e81f3d7fb'),
 'Blowfish Pi P-array first 4 words LE':struct.pack('<4I',0x243f6a88,0x85a308d3,0x13198a2e,0x03707344),
 'SHA1 initial state 5 words LE':struct.pack('<5I',0x67452301,0xefcdab89,0x98badcfe,0x10325476,0xc3d2e1f0),
 'MD5 initial state 4 words LE':struct.pack('<4I',0x67452301,0xefcdab89,0x98badcfe,0x10325476),
 'MD5 sine first 4 words LE':struct.pack('<4I',0xd76aa478,0xe8c7b756,0x242070db,0xc1bdceee),
 'SHA256 K first 4 words LE':struct.pack('<4I',0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5),
 'Twofish q0 first 16 bytes':bytes.fromhex('a967b3e804fda3769a928078e4ddd138'),
 'UPX magic':b'UPX!',
 'Delphi binary form marker':b'TPF0',
}
lines=['Exact constant scans only. No match does not exclude an implementation; packing, code immediates, endian/layout differences defeat these scans. MD5 IV prefix is shared with other hashes.']
for name,pattern in patterns.items():
    hits=[loc(m.start()) for m in re.finditer(re.escape(pattern),b)]
    lines.append(f'{name}; bytes={pattern.hex()}; hits={hits}')
save('34_constant_scan.txt','\n'.join(lines))
manifest=[]
for f in sorted((ROOT/'vendor/omziff').rglob('*')):
    if f.is_file() and 'research' not in f.parts:
        raw=f.read_bytes()
        manifest.append({'path':str(f.relative_to(ROOT)),'bytes':len(raw),'sha256':hashlib.sha256(raw).hexdigest(),'sha1':hashlib.sha1(raw).hexdigest(),'md5':hashlib.md5(raw).hexdigest()})
(ROOT/'docs/reverse_engineering/artifact_manifest.json').write_text(json.dumps(manifest,indent=2)+'\n')
save('35_hashes.txt',json.dumps(manifest,indent=2))
readme=P.parent/'readme.txt'
if readme.exists():
    raw=readme.read_bytes()
    save('25_readme.txt','Source: '+str(readme.relative_to(ROOT))+'\nDecoded cp1252; NUL represented as \\x00.\n'+raw.decode('cp1252').replace('\x00','\\x00'))
print(json.dumps({'target':str(P),'bytes':len(b),'sha256':hashlib.sha256(b).hexdigest(),'sections':sec,'certificate':manual},indent=2))
