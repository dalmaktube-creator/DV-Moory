"""Phase 1b symbol tools: pure-helper tests + monkeypatched tool layer.

Run: PYTHONPATH=src python3 -m unittest tests.test_symbol_tools
No repository code is executed; fixtures are in-memory texts / a temp dir.
"""
import tempfile
import unittest
from collections import OrderedDict
from pathlib import Path
from unittest import mock

from moory import server

TEXTS = {
    "pkg/a.py": (
        '__all__ = ["helper"]\nCONST = 1\n'
        "def helper():\n    return 1\n"
        "class Service:\n"
        "    def run(self):\n        return self.unique_method()\n"
        "    def unique_method(self):\n        return helper()\n"
        "async def fetch():\n    pass\n"
    ),
    "b.py": (
        "from pkg.a import helper as h\nimport pkg.a as aa\nfrom pkg.a import Service\n"
        "h()\naa.helper()\ns = Service()\ns.run()\n"
        'getattr(aa, "helper")\nx = "helper"\n'
        "def local():\n    helper = 1\n    return helper()\n"
    ),
    "c.py": "def helper():\n    return 2\nhelper()\n",
    "d.py": (
        "class Other:\n    def run(self):\n        return 3\n"
        "def use(obj):\n    obj.run()\n    obj.unique_method()\n    return run()\n"
    ),
    "pkg/b.py": "from .a import helper\nfrom . import a\nhelper()\na.helper()\n",
    "e.py": "from pkg.a import *\nhelper()\nfrom external_lib import helper as ext\next()\n",
    "Main.kt": "package app\nclass MainActivity {\n    fun onCreate() {\n    }\n}\nfun topLevel() {}\n",
    "Foo.java": "package app;\npublic class Foo {\n    public static final int MAX = 3;\n"
                "    public void run() {\n    }\n}\n",
    "build/gen.py": "def helper():\n    pass\n",
    "bad.py": "def broken(:\n",
}


def refs(index, symbol, **kw):
    return server._find_references_in_index(index, symbol, **kw)


def by_path_line(result):
    return {(r["path"], r["line"]): r for r in result["references"]}


class PureSymbolTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.index, cls.stats = server._index_from_texts(TEXTS, OrderedDict())

    def test_definitions_kinds_and_homonyms(self):
        found = server._find_symbol_in_index(self.index, "helper")
        self.assertTrue(found["ambiguous"])
        self.assertEqual({s["path"] for s in found["symbols"]},
                         {"pkg/a.py", "c.py", "build/gen.py"})
        kinds = {d["qualified_name"]: d["kind"] for d in self.index["files"]["pkg/a.py"]["defs"]}
        self.assertEqual(kinds, {"CONST": "constant", "helper": "function", "Service": "class",
                                 "Service.run": "method", "Service.unique_method": "method",
                                 "fetch": "async_function"})
        one = server._find_symbol_in_index(self.index, "pkg/a.py::Service.run")
        self.assertEqual(one["total"], 1)
        self.assertEqual(server._find_symbol_in_index(self.index, "hel", match="prefix")["total"], 3)
        self.assertEqual(server._find_symbol_in_index(self.index, "helper", kind="class")["total"], 0)

    def test_exact_references_alias_module_getattr_all_instance(self):
        result = refs(self.index, "pkg/a.py::helper")
        got = by_path_line(result)
        for key in [("b.py", 1), ("b.py", 4), ("b.py", 5), ("b.py", 8),
                    ("pkg/a.py", 1), ("pkg/b.py", 3), ("pkg/b.py", 4)]:
            self.assertEqual(got[key]["confidence"], "exact", key)
        self.assertEqual(got[("b.py", 1)]["kind"], "import")
        self.assertEqual(got[("b.py", 8)]["kind"], "string")   # getattr(aa, "helper")
        self.assertEqual(got[("pkg/a.py", 1)]["role"], "__all__")
        run = by_path_line(refs(self.index, "pkg/a.py::Service.run"))
        self.assertEqual(run[("b.py", 7)]["confidence"], "exact")  # s = Service(); s.run()
        unique = by_path_line(refs(self.index, "unique_method"))
        self.assertEqual(unique[("pkg/a.py", 7)]["confidence"], "exact")  # self.
        self.assertEqual(unique[("d.py", 6)]["confidence"], "name-only")  # obj.

    def test_shadowed_external_and_other_definition_excluded(self):
        result = refs(self.index, "pkg/a.py::helper")
        self.assertEqual(result["excluded"].get("local_shadow"), 1)          # b.local
        self.assertEqual(result["excluded"].get("bound_to_other_definition"), 1)  # c.helper()
        self.assertGreaterEqual(result["excluded"].get("external_import", 0), 1)  # e.ext()
        self.assertNotIn(("c.py", 3), by_path_line(result))

    def test_ambiguous_string_star_and_homonym_method(self):
        result = refs(self.index, "pkg/a.py::helper")
        got = by_path_line(result)
        self.assertEqual(got[("b.py", 9)]["confidence"], "ambiguous")  # "helper" literal
        self.assertEqual(got[("e.py", 2)]["confidence"], "ambiguous")  # star import
        run = by_path_line(refs(self.index, "run"))
        self.assertEqual(run[("d.py", 5)]["confidence"], "ambiguous")  # obj.run(), 3 defs
        self.assertEqual(run[("d.py", 7)]["confidence"], "ambiguous")  # unbound run()

    def test_cache_hit_and_single_file_invalidation(self):
        cache = OrderedDict()
        _, first = server._index_from_texts(TEXTS, cache)
        _, second = server._index_from_texts(TEXTS, cache)
        self.assertEqual(first["cache_misses"], len(TEXTS))
        self.assertEqual(second, {"cache_hits": len(TEXTS), "cache_misses": 0})
        changed = {**TEXTS, "c.py": "def helper():\n    return 9\nhelper()\n"}
        _, third = server._index_from_texts(changed, cache)
        self.assertEqual(third["cache_misses"], 1)

    def test_jvm_outline_approximate_and_no_references(self):
        kotlin = server._find_symbol_in_index(self.index, "onCreate", language="kotlin")
        self.assertEqual(kotlin["symbols"][0]["qualified_name"], "MainActivity.onCreate")
        self.assertTrue(kotlin["symbols"][0]["approximate"])
        java = server._find_symbol_in_index(self.index, "MAX", language="java")
        self.assertEqual(java["symbols"][0]["kind"], "constant")
        self.assertIn("java", refs(self.index, "run")["unsupported_languages"])

    def test_repo_map_budget_focus_and_generated_excluded(self):
        result = server._render_repo_map(self.index, focus="helper", maximum_chars=600)
        self.assertLessEqual(result["characters"], 600)
        self.assertNotIn("build/gen.py", result["map"])
        self.assertEqual(result["excluded_generated_files"], 1)
        self.assertTrue(result["map"].startswith("pkg/a.py"))

    def test_parse_error_tolerated_and_context_attach(self):
        self.assertEqual([e["path"] for e in self.index["parse_errors"]], ["bad.py"])
        result = refs(self.index, "pkg/a.py::helper")
        server._attach_ref_context(result["references"], {"b.py": TEXTS["b.py"]}, "evidence")
        preview = [r for r in result["references"] if r["path"] == "b.py" and r["line"] == 4][0]
        self.assertEqual(preview["preview"], "h()")


class ToolLayerTests(unittest.TestCase):
    def setUp(self):
        server._SYMBOL_FILE_CACHE.clear()
        server._SYMBOL_INDEX_CACHE.clear()
        server._SYMBOL_FILE_CACHE_RECORDS = 0

    def test_working_tree_dirty_file_reparses_only_itself(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "a.py").write_text("def helper():\n    return 1\n")
            (root / "b.py").write_text("from a import helper\nhelper()\n")
            oid = "a" * 40
            listed = f"100644 {oid} 0\ta.py\x00100644 {'b' * 40} 0\tb.py\x00"
            state = {"status": ""}

            def fake_run_git(project, args, **kw):
                output = listed if args[0] == "ls-files" else state["status"]
                return {"ok": True, "exit_code": 0, "output": output, "error": "", "truncated": False}

            projects = {"demo": {"path": root, "repo": "x/y", "branch": "main"}}
            with mock.patch.object(server, "PROJECTS", projects), \
                    mock.patch.object(server, "run_git", fake_run_git):
                first = server.find_references("demo", "helper")
                self.assertTrue(first["ok"], first)
                self.assertEqual(first["cache"]["file_misses"], 2)
                second = server.find_references("demo", "helper")
                self.assertTrue(second["cache"]["index_hit"])
                (root / "b.py").write_text("from a import helper\nhelper()\nhelper()\n")
                state["status"] = " M b.py\x00"
                third = server.find_references("demo", "helper")
                self.assertEqual(third["cache"]["file_misses"], 1)
                self.assertEqual(third["total"], first["total"] + 1)

    def test_ref_inventory_uses_ls_tree_and_blob_batch(self):
        oid_a, oid_b = "a" * 40, "b" * 40
        tree = (f"100644 blob {oid_a} 24\ta.py\x00"
                f"120000 blob {oid_b} 4\tlink.py\x00"
                f"100644 blob {oid_b} 10\t.env.py\x00")

        def fake_run_git(project, args, **kw):
            self.assertEqual(args[:4], ["ls-tree", "-r", "-l", "-z"])
            return {"ok": True, "exit_code": 0, "output": tree, "error": "", "truncated": False}

        projects = {"demo": {"path": Path("/nonexistent"), "repo": "x/y", "branch": "main"}}
        with mock.patch.object(server, "PROJECTS", projects), \
                mock.patch.object(server, "run_git", fake_run_git), \
                mock.patch.object(server, "resolve_read_ref", lambda p, r: (True, "c" * 40)), \
                mock.patch.object(server, "_symbol_blob_bytes",
                                  lambda p, oids: {oid_a: b"def helper():\n    return 1\n"}):
            result = server.find_symbol("demo", "helper", ref="main")
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["scope"], "ref")
        self.assertEqual(result["skipped"]["symlink_or_submodule"], 1)
        self.assertEqual(result["skipped"]["sensitive"], 1)

    def test_registration_and_discoverability(self):
        for name in ("find_symbol", "find_references", "repo_map"):
            self.assertIn(name, server.LOCAL_READ_TOOLS)
            self.assertIn(name, server.CORE_TOOLS)
            self.assertIn(name, server.moory_tool_catalog("core")["tools"]["core"])
        self.assertIn("symbols", server.moory_capabilities())


if __name__ == "__main__":
    unittest.main()
