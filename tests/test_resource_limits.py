import sys
import unittest
from sentinel.core import command, Finding
from sentinel.reporting import export

class ResourceTests(unittest.TestCase):
    def test_output_limit(self):
        code, detail = command(sys.executable, '-c', 'print("x"*20000)')
        self.assertIsNone(code)
        self.assertIn('limit', detail)

    def test_small_output(self):
        code, detail = command(sys.executable, '-c', 'print("ok")')
        self.assertEqual((code, detail), (0, 'ok'))

    def test_terminal_only(self):
        out, text = export([Finding('system','test','INFO','example')])
        self.assertIsNone(out)
        self.assertIn('v1.1.0', text)
