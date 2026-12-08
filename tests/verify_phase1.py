#!/usr/bin/env python3
"""Static-only verification of Phase 1 artifacts, not target application tests."""
import hashlib, json, pathlib, re, struct, unittest, zipfile
import pefile
ROOT=pathlib.Path(__file__).resolve().parents[1]
E=ROOT/'docs/reverse_engineering/evidence'
EXE=ROOT/'vendor/omziff/original/Omziff.exe'
class Phase1Tests(unittest.TestCase):
    def test_manifest_hashes_and_sizes(self):
        entries=json.loads((ROOT/'docs/reverse_engineering/artifact_manifest.json').read_text())
        self.assertTrue(entries)
        self.assertEqual(len(entries),len({x['path'] for x in entries}))
        for entry in entries:
            raw=(ROOT/entry['path']).read_bytes()
            self.assertEqual(len(raw),entry['bytes'],entry['path'])
            for algo in ('sha256','sha1','md5'):
                self.assertEqual(hashlib.new(algo,raw).hexdigest(),entry[algo],entry['path'])
    def test_archive_crc_and_exact_members(self):
        with zipfile.ZipFile(ROOT/'vendor/omziff/omziff.zip') as z:
            self.assertIsNone(z.testzip())
            self.assertEqual(z.namelist(),['Omziff.exe','readme.txt'])
            for name in z.namelist():
                self.assertEqual(z.read(name),(ROOT/'vendor/omziff/original'/name).read_bytes())
    def test_independent_mirror_bytes(self):
        for name in ('Omziff.exe','readme.txt'):
            self.assertEqual((ROOT/'vendor/omziff/original'/name).read_bytes(),(ROOT/'vendor/omziff/liberkey/Omziff/App/Omziff'/name).read_bytes())
        self.assertEqual(hashlib.sha256(EXE.read_bytes()).hexdigest(),'780305adc3193b8f9fd5a9fc80c960590577c09795d209b290d99324971923c7')
    def test_manual_pe_identity_and_authenticode_directory(self):
        raw=EXE.read_bytes(); nt=struct.unpack_from('<I',raw,0x3c)[0]
        self.assertEqual(raw[nt:nt+4],b'PE\0\0')
        self.assertEqual(struct.unpack_from('<H',raw,nt+4)[0],0x14c)
        opt=nt+24
        self.assertEqual(struct.unpack_from('<H',raw,opt)[0],0x10b)
        self.assertEqual(struct.unpack_from('<II',raw,opt+96+8*4),(0,0))
        p=pefile.PE(data=raw)
        self.assertEqual(p.OPTIONAL_HEADER.AddressOfEntryPoint,0x128001)
        self.assertEqual(p.get_section_by_rva(0x128001).Name.rstrip(b'\0'),b'.aspack')
        self.assertEqual(len(p.sections),10)
    def test_resource_inventory_is_not_mistaken_for_unpacked_data(self):
        text=(E/'32_resources.txt').read_text()
        entries=json.loads(text[text.index('['):text.index('\nRESOURCE TYPES:')])
        self.assertEqual(len(entries),100)
        self.assertEqual(sum(not x['within_raw_section'] for x in entries),44)
        form=next(x for x in entries if x['path']=='10/TFORM1/0')
        self.assertFalse(form['within_raw_section'])
        self.assertEqual(form['returned_size'],0)
        self.assertNotIn('16',{x['path'].split('/')[0] for x in entries})
    def test_feature_matrix_covers_brief_without_guessed_classification(self):
        text=(ROOT/'docs/feature_matrix.md').read_text()
        # Phase 3 retired the Phase 1/2 placeholder literal; assert it is gone.
        self.assertNotIn('needs Phase 2 RE',text)
        placeholders={'unknown — requires execution/Phase 4','unestablished — no evidence'}
        rows=[x for x in text.splitlines() if x.startswith('| ')][2:]
        self.assertEqual(len(rows),33)
        names=[]
        for row in rows:
            cells=[c.strip() for c in row.strip('|').split('|')]
            self.assertEqual(len(cells),10)
            self.assertTrue(all(cells))
            # A row's last cell is either an A-E classification (justified in the
            # row) or one of the two Phase 3 placeholder literals. An A-E letter is
            # never paired with a placeholder evidence cell.
            cls=cells[-1]
            if cls not in placeholders:
                self.assertRegex(cls,r'^[A-E]\b',cls)
                self.assertNotIn(cells[1],placeholders)
            names.append(cells[0])
        expected=['File encryption','File decryption','Multiple encryption algorithms','Random password generation','File shredding','File splitting','File merging','File hashing','Random-number generation','Decoy-file generation','File appending','Portable application operation']
        self.assertEqual(names[:12],expected)
    def test_required_reports_and_local_links(self):
        names=['docs/reverse_engineering/00_acquisition.md','docs/reverse_engineering/01_static_analysis.md','docs/reverse_engineering/02_source_and_license.md','docs/security/00_binary_screening.md','docs/feature_matrix.md','TASKS.md','PROGRESS.md','ARCHITECTURE.md','FEATURE_MATRIX.md','SECURITY.md']
        for name in names:
            path=ROOT/name
            self.assertTrue(path.is_file(),name)
            text=path.read_text()
            self.assertTrue(text.strip())
            for dest in re.findall(r'\]\(([^)]+)\)',text):
                if '://' not in dest:
                    self.assertTrue((path.parent/dest.split('#')[0]).exists(),f'{name}: {dest}')
    def test_executable_bits_removed(self):
        for path in (ROOT/'vendor/omziff').rglob('*.exe'):
            self.assertEqual(path.stat().st_mode & 0o111,0,str(path))
if __name__=='__main__':
    print('Command: .venv/bin/python tests/verify_phase1.py',flush=True)
    print('Scope: static file/document consistency only; no Windows execution, AV or crypto round-trip tests.',flush=True)
    print('numbered_evidence_files='+str(len(list(E.glob('[0-9][0-9]_*.txt')))),flush=True)
    unittest.main(verbosity=2)
