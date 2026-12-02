"""The analyzer manual must describe only what rr-agent can actually pass to rrudrok."""
import unittest

from agent import manual
from agent.cells.query import describe, parse_plan, schema
from mcp_server import rrudrok_cli


class ManualTests(unittest.TestCase):
    def test_screens_and_selectors_exist_in_the_rrudrok_wrapper(self):
        self.assertTrue(set(manual.VIEWS) <= rrudrok_cli.VIEWS)
        for view in manual.KINDS:
            self.assertIn("kind", rrudrok_cli.COMMANDS[view], view)
        for view in manual.QUERY_VIEWS:
            self.assertIn("query", rrudrok_cli.COMMANDS[view], view)
        from mcp_server.digest import POD_LISTS
        self.assertEqual(set(manual.POD_SECTIONS), set(POD_LISTS))
        for view in manual.POD_VIEWS:
            self.assertIn("pod", rrudrok_cli.GLOBAL_FILTERS[view], view)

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

    def test_the_need_choice_does_not_reuse_prompt_words(self):
        # 11-28: a choice named 분석 next to "결과 분석" drew all 21 answers.
        from agent.cells.query import request
        from agent.router import _SYSTEM
        self.assertEqual(manual.NEEDS, ("show", "investigate"))
        self.assertNotIn("결과 분석", _SYSTEM)
        self.assertNotIn("분석", request({"run_id": "r1", "focus": {}}))

    def test_commands_are_chosen_before_the_need(self):
        self.assertEqual(list(schema()["properties"]), ["screens", "need"])
        self.assertEqual(schema()["required"], ["screens", "need"])
        self.assertEqual(schema()["properties"]["screens"]["maxItems"], manual.MAX_SCREENS)

    def test_one_command_is_shown_not_investigated(self):
        # 11-29 EC2: "memfd 흔적 있어?" → investigate with one screen → CodeAct 5 min.
        plan = parse_plan('{"screens":[{"view":"drift","kind":"memfd_fileless"}],"need":"investigate"}')
        self.assertEqual((plan["need"], plan["mode"]), ("show", "fixed"))
        plan = parse_plan('{"screens":[{"view":"drift"},{"view":"timeline"}],"need":"investigate"}')
        self.assertEqual((plan["need"], plan["mode"]), ("investigate", "codeact"))

    def test_plan_keeps_only_selectors_each_screen_accepts(self):
        plan = parse_plan('{"need":"show","screens":[{"view":"drift","kind":"memfd_fileless","query":"python","section":"tree"},'
                          '{"view":"pod","kind":"sharing","section":"tree"},{"view":"secrets","query":"-rf"}]}')
        self.assertEqual(plan, {"need": "show", "mode": "fixed", "screens": [
            {"view": "drift", "kind": "memfd_fileless", "query": "python"}, {"view": "pod", "section": "tree"},
            {"view": "secrets"}]})
        self.assertEqual(describe(plan["screens"][1]), "pod(section=tree)")
        plan = parse_plan('{"need":"investigate","screens":[{"view":"drift"},{"view":"drift"},{"view":"timeline"}]}')
        self.assertEqual(plan, {"need": "investigate", "mode": "codeact", "screens": [{"view": "drift"}, {"view": "timeline"}]})
        plan = parse_plan('{"need":"investigate","screens":[{"view":"drift"},{"view":"drift"}]}')
        self.assertEqual(plan, {"need": "show", "mode": "fixed", "screens": [{"view": "drift"}], "asked": "investigate"})
        for raw in ('{"need":"show","screens":[{"view":"memory"}]}', '{"need":"maybe","screens":[{"view":"pods"}]}',
                    '{"need":"show","screens":[]}', '{"need":"show","screens":[{"view":"pods","x":1}]}',
                    '{"need":"show","screens":[{"view":"pods"}],"why":"x"}',
                    '{"need":"show","screens":[{"view":"a"},{"view":"b"},{"view":"c"},{"view":"d"}]}', "[]"):
            with self.subTest(raw=raw), self.assertRaises((ValueError, TypeError)):
                parse_plan(raw)


if __name__ == "__main__":
    unittest.main()
