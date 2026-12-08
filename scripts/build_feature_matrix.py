#!/usr/bin/env python3
"""DEPRECATED Phase 1 skeleton generator.

This built the Phase 1 all-unknown 33x10 feature skeleton. Phase 3 superseded it:
running it now would overwrite docs/feature_matrix.md with the bare skeleton. It is
kept only for provenance; set BUILD_FEATURE_MATRIX_FORCE=1 to run it intentionally.
"""
import os
import pathlib
ROOT=pathlib.Path(__file__).resolve().parents[1]
if os.environ.get('BUILD_FEATURE_MATRIX_FORCE')!='1':
    print('DEPRECATED: would overwrite the Phase 3 matrix. Set BUILD_FEATURE_MATRIX_FORCE=1 to run.')
    raise SystemExit(0)
U='unestablished — no evidence'
cols=['feature','evidence (path/address/string)','purpose','inputs','outputs','format','limitations','security weakness','modern equivalent','classification A–E']
rows=[]
def add(feature,evidence,**kw):
    row={c:U for c in cols}; row['feature']=feature; row['evidence (path/address/string)']=evidence; row.update(kw); rows.append(row)
R='[25_readme.txt](reverse_engineering/evidence/25_readme.txt)'
B='[PROJECT_BRIEF.md](../PROJECT_BRIEF.md), Phase 3'
D='[05_wayback.txt](reverse_engineering/evidence/05_wayback.txt)'
RES='[32_resources.txt](reverse_engineering/evidence/32_resources.txt)'
add('File encryption',R+' ABOUT / ENCRYPTION USAGE (high documentary confidence; no runtime validation)',purpose='Documented: produce encrypted file',inputs='Documented: input file, selected algorithm; passphrase mentioned',outputs='Documented: encrypted output file')
add('File decryption',R+' ABOUT (high documentary confidence)',purpose='Documented: decrypt textual files',inputs='Documented: encrypted file; exact required metadata '+U,outputs='Documented: decrypted file')
add('Multiple encryption algorithms',R+' ABOUT; '+D+' (high documentary confidence)',purpose='Documented: choose Blowfish, Cast128, Gost, IDEA, Misty1, AES/Rijndael, Twofish',inputs='Documented: algorithm selection')
add('Random password generation',R+' PASSWORD GENERATOR USAGE',purpose='Documented: generate random password',outputs='Documented: password',limitations='Documented length 3–20 characters; implementation '+U)
add('File shredding',R+' FILE SHREDDER USAGE',purpose='Documented: delete files; claims DOD 5220.22-M, not validated',inputs='Documented: single or multiple files')
add('File splitting',R+' FILE SPLITTER USAGE',purpose='Documented: split larger files into user-sized segments',inputs='Documented: input file and segment size',outputs='Documented: .oss segments and .omf rejoin-details file',format='Documented extensions .oss / .omf; internal layout '+U,limitations='Readme says do not modify/delete .omf')
add('File merging',B+'; '+R+' mentions rejoin details (medium inference, behavior unverified)',purpose='Rejoining split output is inferred from readme; exact behavior '+U)
add('File hashing',R+' HISTORY v2.0.0 and v3.1',purpose='Documented: create file hash',outputs='Documented: hash; encoding '+U)
add('Random-number generation',R+' HISTORY v3.0.0',purpose='Documented: random numbers; cryptographic-security claim unverified',outputs='Documented: random numbers; range/encoding '+U)
add('Decoy-file generation',R+' HISTORY v3.0.0',purpose='Documented: directory of useless files to obscure a hidden sensitive file',outputs='Documented: decoy files')
add('File appending',R+' HISTORY v3.0.0 / v3.0.9.6',purpose='Documented: append one file to another',inputs='Documented: two files')
add('Portable application operation',R+' ABOUT; '+D+' FAQ',purpose='Documented: standalone USB-portable application',limitations='Readme says tested only on XP; archived site says XP/2000/98/98SE. Neither claim validated here')
add('Password visibility toggle',R+' HISTORY v3.0.1: Hide/Show password',purpose='Documented: hide/show password')
add('Configurable password length',R+' PASSWORD GENERATOR USAGE',purpose='Documented: choose length',inputs='Documented: 3–20 characters')
add('Additional password-generator options',R+' HISTORY v3.0.1: More password generator options',purpose=U)
add('Save generated passphrase to text file',R+' ENCRYPTION USAGE step 3',purpose='Documented: save generated passphrase',inputs='Documented: generated passphrase',outputs='Documented: text file',format='Documented: textfile; encoding '+U)
add('Algorithm reminder prompt',R+' HISTORY v0.0.8.8',purpose='Documented: remind user of algorithm used; v3.3 retention '+U)
add('Output filename/location selection',R+' ENCRYPTION USAGE step 2; [29_imports_exports.txt](reverse_engineering/evidence/29_imports_exports.txt) GetSaveFileNameA IAT 0x5291fd',inputs='Documented: filename and location')
add('HAVAL hashing candidate',R+' HISTORY v3.1: Fixed file hash Haval bug (medium current-feature confidence)',purpose='Historical hash feature; parameters '+U)
for alg in ['CAST256','MARS','RC2','RC5','RC6']:
    add(alg+' historical cipher candidate',R+' ALGORITHMS explicitly says v0.0.8.5 (low confidence for v3.3)',purpose='Historical block-cipher listing; current availability '+U)
add('Window geometry settings candidate','[49_static_summary.txt](reverse_engineering/evidence/49_static_summary.txt): LiberKey-only Omziff.ini [settings] Left/Top/Width/Height/State (medium inference)',purpose='Configuration candidate; original ZIP contains no INI',format='INI in repack; application read/write behavior '+U)
add('Main GUI form',RES+' 10/TFORM1/0 RVA 0x11bc78; packed/unbacked, name only (high confidence)',purpose=U)
add('Standard dialog template',RES+' 5/DLGTEMPLATE/0 RVA 0x115254; packed/unbacked, name only (high confidence)')
add('Help/confirmation/button assets',RES+' bitmap names BBHELP, BBOK, BBCANCEL etc.; framework assets, NOT proven UI actions')
add('File/directory selection widget assets',RES+' JVFILENAMEEDITGLYPH / JVDIRECTORYEDITGLYPH; names only, no decoded controls')
add('XP common-controls visual integration','[47_embedded_manifest.txt](reverse_engineering/evidence/47_embedded_manifest.txt): Microsoft.Windows.Common-Controls version 6.0.0.0 (high metadata confidence)',purpose='Manifest requests common-controls assembly; appearance unverified')
add('Application icon',RES+' 14/MAINICON/1033 RVA 0x12955c and 3/1/1033 RVA 0x129570',purpose='Icon/group resources present; original art not licensed for reuse')
add('Shell-context-menu integration (documented absent)',D+' FAQ says not implemented to preserve portability (high documentary confidence)',limitations='Author says no shell extension; runtime registry behavior '+U)
add('Command-prompt launcher candidate','[50_search_log.txt](reverse_engineering/evidence/50_search_log.txt): indexed TechRepublic description; full page 403 in [53](reverse_engineering/evidence/53_techrepublic.txt) (low confidence, not binary evidence)')
text='''# Omziff feature matrix — Phase 1 skeleton

This is an evidence-limited inventory, NOT a verified behavioral comparison. The first twelve rows cover all Phase 3 requirements in PROJECT_BRIEF.md. Additional rows track recovered readme claims, resource names and explicitly labelled leads. A resource name does not establish a menu action. No binary was executed; the application is ASPack-packed.

Confidence is stated in evidence cells where relevant: document wording can be high confidence while actual behavior remains unverified. All unestablished cells use the Phase 3 placeholder `unestablished — no evidence`. No modernization decision or A–E assignment is guessed from the feature name.

Classification legend for later work: A preserve unchanged; B preserve with improvements; C replace with safer implementation; D legacy compatibility only; E new functionality. Classification is intentionally deferred, not a claim that the category list is missing.

'''
text+='| '+' | '.join(cols)+' |\n| '+' | '.join(['---']*len(cols))+' |\n'
for row in rows:
    text+='| '+' | '.join(row[c].replace('|','\\|') for c in cols)+' |\n'
text+='\nSecurity and compatibility properties remain unknown unless explicitly documented above. Exact key/IV/salt handling, algorithm modes, file-format structure, RNG quality and secure deletion effectiveness require Phase 2 RE plus an authorized external Windows sandbox. The resource directory is fully inventoried separately; reusable framework glyphs/cursors are not asserted as additional end-user features.\n'
(ROOT/'docs/feature_matrix.md').write_text(text)
print('Command: .venv/bin/python scripts/build_feature_matrix.py')
print('feature_rows='+str(len(rows)))
print('column_count='+str(len(cols)))
assert len({r['feature'] for r in rows})==len(rows)
assert all(r['classification A–E']==U for r in rows)
print('unique feature rows and explicit deferred classifications: PASS')
