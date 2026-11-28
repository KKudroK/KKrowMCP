"""The analyzer manual must describe only what rr-agent can actually pass to rrudrok."""
import unittest

from agent import manual
from agent.cells.query import describe, parse_plan, schema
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

    def test_router_and_tool_choice_share_one_prefix_with_both_manuals(self):
        import inspect
        from agent.cells import query_codeact
        from agent.router import _SYSTEM
        for part in (manual.ROUTE_MANUAL, manual.VIEW_MANUAL, manual.PICK_RULES):
            self.assertIn(part, _SYSTEM)
        self.assertIn("VIEW_MANUAL", inspect.getsource(query_codeact.run))

    def test_need_is_chosen_before_the_screens(self):
        self.assertEqual(list(schema()["properties"]), ["need", "screens"])
        self.assertEqual(schema()["properties"]["screens"]["maxItems"], manual.MAX_SCREENS)

    def test_plan_keeps_only_selectors_each_screen_accepts(self):
        plan = parse_plan('{"need":"보기","screens":[{"view":"drift","kind":"memfd_fileless","query":"python","section":"tree"},'
                          '{"view":"pod","kind":"sharing","section":"tree"},{"view":"secrets","query":"-rf"}]}')
        self.assertEqual(plan, {"need": "보기", "mode": "fixed", "screens": [
            {"view": "drift", "kind": "memfd_fileless", "query": "python"}, {"view": "pod", "section": "tree"},
            {"view": "secrets"}]})
        self.assertEqual(describe(plan["screens"][1]), "pod(section=tree)")
        plan = parse_plan('{"need":"분석","screens":[{"view":"drift"},{"view":"drift"},{"view":"timeline"}]}')
        self.assertEqual(plan, {"need": "분석", "mode": "codeact", "screens": [{"view": "drift"}, {"view": "timeline"}]})
        for raw in ('{"need":"보기","screens":[{"view":"memory"}]}', '{"need":"maybe","screens":[{"view":"pods"}]}',
                    '{"need":"보기","screens":[]}', '{"need":"보기","screens":[{"view":"pods","x":1}]}',
                    '{"need":"보기","screens":[{"view":"pods"}],"why":"x"}',
                    '{"need":"보기","screens":[{"view":"a"},{"view":"b"},{"view":"c"},{"view":"d"}]}', "[]"):
            with self.subTest(raw=raw), self.assertRaises((ValueError, TypeError)):
                parse_plan(raw)


if __name__ == "__main__":
    unittest.main()
