import hashlib
import importlib.util
from pathlib import Path
import tempfile
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'lab-worker'))
spec = importlib.util.spec_from_file_location('worker_core', Path(__file__).resolve().parents[1] / 'lab-worker/worker_core.py')
w = importlib.util.module_from_spec(spec); spec.loader.exec_module(w)

class WorkspaceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / 'work'; self.root.mkdir()
        (self.root/'a.txt').write_text('سلام', encoding='utf-8')
    def test_read_write_guard(self):
        before = w.read_text(self.root, 'a.txt')
        self.assertEqual(before['text'], 'سلام')
        with self.assertRaises(w.WorkerError): w.write_text(self.root, 'a.txt', 'no', 'wrong')
        w.write_text(self.root, 'a.txt', 'updated', before['sha256'])
        self.assertEqual(w.read_text(self.root, 'a.txt')['text'], 'updated')
        w.write_text(self.root, 'new.txt', 'new', 'new')
        with self.assertRaises(w.WorkerError): w.write_text(self.root, 'new.txt', 'oops', 'new')
    def test_paths(self):
        for p in ('../x', '/x', 'a/../x', 'C:/x', 'a\\x', 'NUL', 'con.txt', 'a//x', 'x.'):
            with self.subTest(path=p), self.assertRaises(w.WorkerError): w._path(self.root, p, must_exist=False)
    def test_symlink(self):
        outside = Path(self.tmp.name)/'secret'; outside.write_text('private')
        link = self.root/'link'
        try: link.symlink_to(outside)
        except OSError: self.skipTest('symlinks unavailable')
        with self.assertRaises(w.WorkerError): w.read_text(self.root, 'link')
        self.assertNotIn('link', [x['name'] for x in w.list_files(self.root)['entries']])
    def test_no_shell_or_unknown_fields(self):
        for job in ({'id':'a'*32,'action':'shell','cmd':'whoami'},
                    {'id':'a'*32,'action':'device_info','cmd':'whoami'}):
            with self.assertRaises(w.WorkerError): w.execute(self.root, job)
        self.assertIn('logical_cpu_count', w.execute(self.root, {'id':'a'*32,'action':'device_info'}))

    def test_nested_and_sensitive_files(self):
        (self.root/'sub').mkdir(); (self.root/'sub'/'x').write_text('ok')
        (self.root/'.env').write_text('secret')
        self.assertEqual(w.list_files(self.root,'sub')['entries'][0]['name'],'x')
        self.assertNotIn('.env', [x['name'] for x in w.list_files(self.root)['entries']])
        with self.assertRaises(w.WorkerError): w.read_text(self.root,'.env')
        with self.assertRaises(w.WorkerError): w.write_text(self.root,'.env','bad','new')

    def test_hardlinks_not_readable(self):
        import os
        try: os.link(self.root/'a.txt', self.root/'link.txt')
        except OSError: self.skipTest('hard links unavailable')
        with self.assertRaises(w.WorkerError): w.read_text(self.root,'link.txt')

    def test_unittest_fixed_and_opt_in(self):
        (self.root/'tests').mkdir()
        (self.root/'tests'/'test_demo.py').write_text('import unittest\nclass TestA(unittest.TestCase):\n def test_a(self): self.assertEqual(1,1)\n')
        job={'id':'a'*32,'action':'run_tests'}
        with self.assertRaises(w.WorkerError): w.execute(self.root,job)
        output=w.execute(self.root,job,allow_tests=True)
        self.assertEqual(output['exit_code'],0)
        self.assertFalse(output['timed_out'])
        self.assertIn('OK',output['output'])

    def test_oversize(self):
        (self.root/'big').write_bytes(b'x'*(w.MAX_BYTES+1))
        with self.assertRaises(w.WorkerError): w.read_text(self.root, 'big')
        with self.assertRaises(w.WorkerError): w.write_text(self.root, 'huge', 'x'*(w.MAX_BYTES+1), 'new')

if __name__ == '__main__': unittest.main()
