import importlib.util
from pathlib import Path
import sys
import unittest
from unittest.mock import patch
root=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(root/'lab-worker'))
spec=importlib.util.spec_from_file_location('lab_worker_client',root/'lab-worker/worker.py')
w=importlib.util.module_from_spec(spec);spec.loader.exec_module(w)

class ClientTests(unittest.TestCase):
    def test_https_only_and_no_credentials_in_url(self):
        self.assertEqual(w.base_url('https://example.com/'),'https://example.com')
        for url in ('http://example.com', 'https://u:p@example.com', 'https://example.com/x', 'https://example.com/?x=1'):
            with self.subTest(url=url), self.assertRaises(ValueError): w.base_url(url)
    def test_work_loop_sends_result(self):
        with patch.object(w, 'send', side_effect=[{'claim':{'job':{'id':'a'*32,'action':'device_info'},'lease_id':'b'*32}}, {'ok':True}]) as send:
            self.assertTrue(w.work_once('https://example.com', b'x'*32, Path('.')))
            self.assertTrue(send.call_args.args[3]['result']['ok'])
    def test_no_job(self):
        with patch.object(w,'send',return_value={'claim':None}):
            self.assertFalse(w.work_once('https://example.com',b'x'*32,Path('.')))

if __name__ == '__main__': unittest.main()
