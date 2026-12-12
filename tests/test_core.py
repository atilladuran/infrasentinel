import unittest
import tempfile
import json
from sentinel.core import threshold, Finding, command
from sentinel.reporting import export

class TestCore(unittest.TestCase):
    def test_thresholds(self):
        self.assertEqual([threshold(x) for x in (0,79,80,94,95,100)],['PASS','PASS','WARNING','WARNING','CRITICAL','CRITICAL'])
    def test_missing_command(self):
        self.assertIsNone(command('infrasentinel-nonexistent-command')[0])
    def test_export(self):
        with tempfile.TemporaryDirectory() as d:
            out,_=export([Finding('test','sample','INFO','<script>')],d)
            self.assertEqual(json.loads((out/'report.json').read_text())['summary'],{'INFO':1})
            self.assertIn('&lt;script&gt;',(out/'report.html').read_text())
            self.assertTrue((out/'report.csv').exists())

if __name__=='__main__':
    unittest.main()
