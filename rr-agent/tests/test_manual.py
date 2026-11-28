"""The analyzer manual must describe only what rr-agent can actually pass to rrudrok."""
import unittest

from agent import manual
from agent.cells.query import PICK_SYSTEM, parse_plan
from mcp_server import rrudrok_cli


class ManualTests(unittest.TestCase):
    def test_screens_and_selectors_exist_in_the_rrudrok_wrapper(self):
        self.assertTrue(set(manual.VIEWS) <= rrudrok_cli.VIEWS)
        self.assertTrue(set(manual.KINDS) <= rrudrok_cli.KINDS)
        self.assertTrue(set(manual.QUERY_VIEWS) <= rrudrok_cli.QUERIES)
        self.assertTrue(set(manual.POD_SECTIONS) <= rrudrok_cli.SECTIONS)

    def test_every_screen_and_kind_is_described(self):
        for view in manual.VIEWS:
            self.assertIn(f"- {view}:", manual.VIEW_MANUAL)
        for kinds in manual.KINDS.values():
            for kind in kinds:
                self.assertIn(kind, manual.VIEW_MANUAL)
        for section in manual.POD_SECTIONS:
            self.assertIn(section, manual.VIEW_MANUAL)

    def test_picker_and_codeact_read_the_same_view_manual(self):
        import inspect
        from agent.cells import query_codeact
        self.assertTrue(PICK_SYSTEM.startswith(manual.VIEW_MANUAL))
        self.assertIn("VIEW_MANUAL", inspect.getsource(query_codeact.run))

    def test_plan_keeps_only_selectors_the_screen_accepts(self):
        self.assertEqual(parse_plan('{"plan":"view","view":"drift","kind":"memfd_fileless","query":"python","section":"tree"}'),
                         {"plan": "view", "view": "drift", "why": "", "kind": "memfd_fileless", "query": "python"})
        self.assertEqual(parse_plan('{"plan":"view","view":"pod","kind":"sharing","section":"tree"}'),
                         {"plan": "view", "view": "pod", "why": "", "section": "tree"})
        self.assertEqual(parse_plan('{"plan":"view","view":"secrets","query":"-rf"}'),
                         {"plan": "view", "view": "secrets", "why": ""})
        self.assertEqual(parse_plan('{"plan":"codeact","view":"none","why":"여러 화면"}'),
                         {"plan": "codeact", "view": "none", "why": "여러 화면"})
        for raw in ('{"plan":"view","view":"memory"}', '{"plan":"maybe"}', '{"plan":"view","view":"pods","x":1}', "[]"):
            with self.subTest(raw=raw), self.assertRaises((ValueError, TypeError)):
                parse_plan(raw)


if __name__ == "__main__":
    unittest.main()
