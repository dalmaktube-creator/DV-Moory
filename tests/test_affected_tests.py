"""Phase 2a affected_tests: pure selector fixtures + tool-layer guards.

Run: PYTHONPATH=src python3 -m unittest tests.test_affected_tests
No repository code is executed; fixtures are in-memory texts.
"""
import asyncio
import os
import threading
import time
import unittest
from unittest import mock

# Importing moory.server must not stat the live install registry
# (inaccessible inside the sandbox, PermissionError at import).
os.environ.setdefault("MOORY_ROOT", "/tmp/moory-test-root")
from moory import server

BASE = {
    "pkg/__init__.py": "from .a import helper\n",
    "pkg/a.py": "def helper():\n    return 1\n",
    "pkg/b.py": "from .a import helper\ndef use():\n    return helper()\n",
    "pkg/c.py": "import pkg.b\n",
    "other.py": "x = 1\n",
    "tests/test_a.py": "from pkg.a import helper\ndef test_h():\n    assert helper()\n",
    "tests/test_b.py": "from pkg import b\ndef test_b():\n    pass\n",
    "tests/test_c.py": "import pkg.c\ndef test_c():\n    pass\n",
    "tests/test_other.py": "import other\ndef test_o():\n    pass\n",
    "tests/test_mock.py": (
        "from unittest.mock import patch\ndef test_m():\n"
        "    with patch('pkg.a.helper'):\n        pass\n"),
    "tests/test_load.py": (
        "import importlib.util\n"
        "spec = importlib.util.spec_from_file_location('a', 'pkg/a.py')\n"),
    "tests/test_star.py": "from pkg.a import *\ndef test_s():\n    pass\n",
    "tests/conftest.py": "x = 1\n",
    "tests/sub/test_sub.py": "def test_s():\n    pass\n",
    "tests/sub/conftest.py": "x = 1\n",
    "README.md": "# hi\n",
    "data.json": "{}\n",
    "tests/test_data.py": "def test_d():\n    open('data.json')\n",
}


def select(base, head, changed, **kw):
    base_index, _ = server._index_from_texts(base)
    head_index, _ = server._index_from_texts(head)
    return server._affected_tests_in_indexes(
        base_index, head_index, changed, set(base), set(head), **kw)


def paths(result):
    return [item["path"] for item in result["selected_tests"]]


class SelectorTests(unittest.TestCase):
    def test_direct_transitive_string_literal_and_star(self):
        result = select(BASE, BASE, [{"status": "M", "path": "pkg/a.py"}])
        for expected in ("tests/test_a.py", "tests/test_b.py", "tests/test_c.py",
                         "tests/test_mock.py", "tests/test_load.py",
                         "tests/test_star.py"):
            self.assertIn(expected, paths(result))
        self.assertNotIn("tests/test_other.py", paths(result))
        item = next(i for i in result["selected_tests"]
                    if i["path"] == "tests/test_c.py")
        self.assertEqual(item["confidence"], "high")
        self.assertEqual(item["reasons"][0]["via"][0], "pkg/a.py")
        self.assertEqual(item["reasons"][0]["via"][-1], "tests/test_c.py")

    def test_init_reexport_wakes_package_dependents(self):
        result = select(BASE, BASE, [{"status": "M", "path": "pkg/__init__.py"}])
        self.assertIn("tests/test_b.py", paths(result))
        self.assertIn("tests/test_a.py", paths(result))

    def test_union_base_head_deleted_import_and_deleted_file(self):
        head = dict(BASE)
        head["tests/test_a.py"] = "def test_h():\n    pass\n"
        result = select(BASE, head, [{"status": "M", "path": "pkg/a.py"}])
        self.assertIn("tests/test_a.py", paths(result))  # base edge survives
        head2 = {k: v for k, v in BASE.items() if k != "pkg/a.py"}
        result = select(BASE, head2, [{"status": "D", "path": "pkg/a.py"}])
        self.assertIn("tests/test_a.py", paths(result))

    def test_rename_uses_old_and_new_path(self):
        head = dict(BASE)
        head["pkg/a2.py"] = head.pop("pkg/a.py")
        result = select(BASE, head, [{"status": "R", "old_path": "pkg/a.py",
                                      "path": "pkg/a2.py"}])
        self.assertIn("tests/test_a.py", paths(result))

    def test_conftest_subtree_and_root(self):
        result = select(BASE, BASE,
                        [{"status": "M", "path": "tests/sub/conftest.py"}])
        self.assertEqual(paths(result), ["tests/sub/test_sub.py"])
        result = select(BASE, BASE, [{"status": "M", "path": "tests/conftest.py"}])
        self.assertIn("tests/sub/test_sub.py", paths(result))
        self.assertIn("tests/test_data.py", paths(result))

    def test_global_config_lockfile_workflow_expand_all(self):
        for path in ("pyproject.toml", "requirements.lock", "requirements.txt",
                     ".github/workflows/ci.yml", "pytest.ini", "tox.ini"):
            result = select(BASE, BASE, [{"status": "M", "path": path}])
            self.assertTrue(result["all_tests_selected"], path)
            self.assertEqual(result["selected_count"], result["total_tests"])

    def test_docs_only_and_referenced_doc(self):
        result = select(BASE, BASE, [{"status": "M", "path": "README.md"}])
        self.assertEqual(paths(result), [])
        texts = dict(BASE)
        texts["tests/test_readme.py"] = "def test_r():\n    open('README.md')\n"
        result = select(texts, texts, [{"status": "M", "path": "README.md"}])
        self.assertEqual(paths(result), ["tests/test_readme.py"])

    def test_unknown_file_expands_unless_referenced(self):
        result = select(BASE, BASE, [{"status": "M", "path": "data.json"}])
        self.assertEqual(paths(result), ["tests/test_data.py"])
        result = select(BASE, BASE, [{"status": "M", "path": "mystery.bin"}])
        self.assertTrue(result["all_tests_selected"])
        result = select(BASE, BASE, [{"status": "M", "path": "app.go"}])
        self.assertTrue(result["all_tests_selected"])  # Go out of scope

    def test_name_mapping_and_homonyms(self):
        texts = {"foo.py": "x = 1\n", "tests/test_foo.py": "def test_f():\n    pass\n",
                 "bar.py": "y = 1\n", "tests/test_bar.py": "def test_b():\n    pass\n"}
        result = select(texts, texts, [{"status": "M", "path": "foo.py"}])
        self.assertEqual(paths(result), ["tests/test_foo.py"])
        self.assertEqual(result["selected_tests"][0]["reasons"][0]["rule"],
                         "name_mapping")
        texts = {"x/foo.py": "x = 1\n", "y/foo.py": "y = 1\n",
                 "tests/test_foo.py": "def test_f():\n    pass\n",
                 "tests/test_z.py": "def test_z():\n    pass\n"}
        result = select(texts, texts, [{"status": "M", "path": "y/foo.py"}])
        self.assertIn("tests/test_foo.py", paths(result))

    def test_changed_test_always_selected_deleted_test_not_runnable(self):
        result = select(BASE, BASE, [{"status": "M", "path": "tests/test_other.py"}])
        self.assertEqual(paths(result), ["tests/test_other.py"])
        head = {k: v for k, v in BASE.items() if k != "tests/test_other.py"}
        result = select(BASE, head, [{"status": "D", "path": "tests/test_other.py"}])
        self.assertNotIn("tests/test_other.py", paths(result))
        self.assertEqual(result["deleted_tests"], ["tests/test_other.py"])

    def test_dynamic_loader_and_plugin_and_parse_error_expand(self):
        texts = {"a.py": "x = 1\n", "b.py": "y = 1\n",
                 "tests/test_dyn.py": "import importlib\nm = importlib.import_module(name)\n",
                 "tests/test_b.py": "import b\ndef test_b():\n    pass\n"}
        result = select(texts, texts, [{"status": "M", "path": "a.py"}])
        self.assertIn("tests/test_dyn.py", paths(result))
        texts = dict(BASE)
        texts["pkg/a.py"] = "from importlib.metadata import entry_points\nentry_points()\n"
        result = select(texts, texts, [{"status": "M", "path": "pkg/a.py"}])
        self.assertTrue(result["all_tests_selected"])
        texts = dict(BASE)
        texts["pkg/a.py"] = "def broken(:\n"
        base_index, _ = server._index_from_texts(texts)
        base_index["parse_errors"] = [{"path": "pkg/a.py", "error": "x"}]
        result = server._affected_tests_in_indexes(
            base_index, base_index, [{"status": "M", "path": "pkg/a.py"}],
            set(texts), set(texts))
        self.assertTrue(result["all_tests_selected"])

    def test_threshold_becomes_all_and_budget(self):
        texts = {"a.py": "x = 1\n",
                 **{f"tests/test_{i}.py": "import a\n" for i in range(3)},
                 "tests/test_9.py": "def test_9():\n    pass\n"}
        result = select(texts, texts, [{"status": "M", "path": "a.py"}])
        self.assertTrue(result["all_tests_selected"])
        self.assertEqual(len(paths(result)), 4)
        result = select(BASE, BASE, [{"status": "M", "path": "pyproject.toml"}],
                        maximum_chars=1000)
        self.assertLessEqual(result["returned_chars"], 1000)
        self.assertTrue(result["budget_truncated"])
        self.assertGreater(result["omitted_selected"], 0)
        self.assertEqual(result["selected_count"], result["total_tests"])

    def test_selector_chunks_and_non_runnable(self):
        texts = {"a.py": "x = 1\n",
                 **{f"tests/test_{i:02d}.py": "import a\n"
                    for i in range(70)},
                 "tests/helpers_tests.py": "import a\n"}
        result = select(texts, texts, [{"status": "M", "path": "a.py"}])
        chunks = result["selector_chunks"]
        self.assertEqual([len(c) for c in chunks], [64, 6])
        self.assertEqual(result["non_runnable_selected"],
                         ["tests/helpers_tests.py"])

    def test_parse_error_in_dependent_expands(self):
        texts = dict(BASE)
        base_index, _ = server._index_from_texts(texts)
        base_index["parse_errors"] = [{"path": "pkg/b.py", "error": "x"}]
        result = server._affected_tests_in_indexes(
            base_index, base_index, [{"status": "M", "path": "other.py"}],
            set(texts), set(texts))
        self.assertTrue(result["all_tests_selected"])
        self.assertIn("parse_error_index_expands",
                      [e["rule"] for e in result["expansions"]])

    def test_confidence_is_weakest_edge_on_path(self):
        texts = {"x/foo.py": "x = 1\n", "y/foo.py": "y = 1\n",
                 "tests/test_foo.py": "def test_f():\n    pass\n",
                 "tests/test_z.py": "def test_z():\n    pass\n",
                 "tests/test_w.py": "def test_w():\n    pass\n"}
        result = select(texts, texts, [{"status": "M", "path": "y/foo.py"}])
        item = next(i for i in result["selected_tests"]
                    if i["path"] == "tests/test_foo.py")
        self.assertEqual(item["confidence"], "low")


class UntrackedAndCacheTests(unittest.TestCase):
    def test_untracked_module_and_test_are_selectable(self):
        texts = dict(BASE)
        texts["pkg/newmod.py"] = "def fresh():\n    return 1\n"
        texts["tests/test_newmod.py"] = (
            "from pkg.newmod import fresh\n"
            "def test_f():\n    assert fresh()\n")
        result = select(BASE, texts,
                        [{"status": "A", "path": "pkg/newmod.py"}])
        self.assertIn("tests/test_newmod.py", paths(result))

    def test_symbol_inventory_includes_untracked_nonignored(self):
        listed = "100644 " + "a" * 40 + " 0\tpkg/a.py\x00"
        status = "?? pkg/newmod.py\x00?? tests/test_newmod.py\x00"
        def fake_run_git(project, args, **kw):
            output = listed if args[0] == "ls-files" else status
            return {"ok": True, "output": output, "truncated": False}
        with mock.patch.object(server, "run_git", fake_run_git):
            inventory = server._symbol_inventory("demo", "")
        by_path = {e["path"]: e for e in inventory["entries"]}
        self.assertIn("pkg/newmod.py", by_path)
        self.assertTrue(by_path["pkg/newmod.py"]["untracked"])
        self.assertTrue(by_path["pkg/newmod.py"]["dirty"])
        self.assertIn("tests/test_newmod.py", by_path)

    def test_graph_cache_reused_for_same_key(self):
        index, _ = server._index_from_texts(BASE)
        calls = []
        real = server._affected_graph
        def counting(indexes, files):
            calls.append(1)
            return real(indexes, files)
        server._AFFECTED_GRAPH_CACHE.clear()
        with mock.patch.object(server, "_affected_graph", counting):
            for _ in range(2):
                result = server._affected_tests_in_indexes(
                    index, index, [{"status": "M", "path": "pkg/a.py"}],
                    set(BASE), set(BASE), graph_key=("demo", "fp", "fp", "inv"))
                self.assertIn("tests/test_a.py", paths(result))
        self.assertEqual(len(calls), 1)
        server._AFFECTED_GRAPH_CACHE.clear()



class LightIndexTests(unittest.TestCase):
    """The light record must select exactly what the full index did."""

    def light_index(self, texts):
        files, errors = {}, []
        for path, text in texts.items():
            if not path.endswith(".py"):
                continue
            record = server._parse_affected_file(text)
            if record.get("error"):
                errors.append({"path": path, **record["error"]})
            files[path] = {
                "path": path, "language": "python",
                "module": server._symbol_module(path),
                "is_init": path.endswith("__init__.py"),
                "content_key": "x", "record": record}
        return {"files": files, "parse_errors": errors}

    def test_light_matches_full_selection(self):
        for changed in ("pkg/a.py", "pkg/__init__.py", "README.md",
                        "data.json", "pyproject.toml", "tests/conftest.py",
                        "other.py", "pkg/b.py"):
            full, _ = server._index_from_texts(BASE)
            expected = server._affected_tests_in_indexes(
                full, full, [{"status": "M", "path": changed}],
                set(BASE), set(BASE))
            light = self.light_index(BASE)
            actual = server._affected_tests_in_indexes(
                light, light, [{"status": "M", "path": changed}],
                set(BASE), set(BASE))
            self.assertEqual(paths(actual), paths(expected), changed)
            self.assertEqual(actual["selected_count"],
                             expected["selected_count"], changed)

    def test_light_record_dynamic_and_string_refs(self):
        record = server._parse_affected_file(
            "import importlib, subprocess\n"
            "m = importlib.import_module('pkg.a')\n"
            "subprocess.run(['x'])\n"
            "spec = spec_from_file_location('a', 'pkg/a.py')\n")
        markers = server._affected_dynamic_markers({"record": record})
        self.assertIn("dynamic_import", markers)
        self.assertIn("subprocess", markers)
        self.assertIn("pkg/a.py",
                      [lit["value"] for lit in record["literals"]])
        broken = server._parse_affected_file("def broken(:\n")
        self.assertIsNotNone(broken["error"])

    def test_disk_cache_roundtrip_and_corrupt_is_miss(self):
        import tempfile
        from pathlib import Path as _Path
        key = "a" * 40
        record = server._parse_affected_file("import pkg.a\n")
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.object(server, "ROOT", _Path(tmp)):
                server._affected_disk_put(key, record)
                self.assertEqual(server._affected_disk_get(key), record)
                cache_file = (_Path(tmp) / "state/affected-cache"
                              / f"{key}.json")
                cache_file.write_text("{not json")
                self.assertIsNone(server._affected_disk_get(key))
                cache_file.write_text('{"imports": "nope"}')
                self.assertIsNone(server._affected_disk_get(key))
        self.assertIsNone(server._affected_disk_get("../escape"))

    def test_symbol_cache_eviction_accounting(self):
        # A dv_bot-sized project exceeds the record cap; eviction
        # must keep the counter exact (literals included) so the
        # cache does not evict itself empty.
        server._SYMBOL_FILE_CACHE.clear()
        server._SYMBOL_FILE_CACHE_RECORDS = 0
        record = {"defs": [{}], "refs": [{}, {}], "imports": [{}],
                  "literals": [{}, {}, {}]}
        try:
            with mock.patch.object(server,
                                   "SYMBOL_FILE_CACHE_MAX_RECORDS", 10):
                for i in range(5):
                    server._symbol_cache_put((f"key{i}", "python"), record)
            total = sum(len(r["defs"]) + len(r["refs"]) + len(r["imports"])
                        + len(r.get("literals", []))
                        for r in server._SYMBOL_FILE_CACHE.values())
            self.assertEqual(server._SYMBOL_FILE_CACHE_RECORDS, total)
            self.assertLessEqual(total, 10)
        finally:
            server._SYMBOL_FILE_CACHE.clear()
            server._SYMBOL_FILE_CACHE_RECORDS = 0


class ToolLayerTests(unittest.TestCase):
    def test_registration_read_scope_discoverability(self):
        self.assertIn("affected_tests", server.LOCAL_READ_TOOLS)
        self.assertIn("affected_tests", server.CORE_TOOLS)
        self.assertIn("affected_tests",
                      server.moory_tool_catalog("core")["tools"]["core"])
        self.assertTrue(server._is_read_tool("affected_tests"))
        self.assertEqual(server._required_scope("affected_tests"), "moory:read")
        self.assertIn("affected_tests", server.moory_capabilities())

    def test_explicit_paths_mode_and_invalid_combinations(self):
        index, _ = server._index_from_texts(BASE)
        built = {"index": index, "meta": {"skipped": {"too_large": 0}}}
        projects = {"demo": {"path": server.Path("/nonexistent"),
                             "repo": "x/y", "branch": "main"}}
        with mock.patch.object(server, "PROJECTS", projects), \
                mock.patch.object(server, "_get_affected_index",
                                  lambda p, r: built), \
                mock.patch.object(server, "_all_tracked_files",
                                  lambda p, r: (set(BASE), 0)):
            result = server.affected_tests("demo", changed_paths=["pkg/a.py"])
            self.assertTrue(result["ok"], result)
            self.assertEqual(result["mode"], "explicit_paths")
            self.assertIn("tests/test_a.py", paths(result))
            bad = server.affected_tests("demo", base_ref="main",
                                        changed_paths=["pkg/a.py"])
            self.assertFalse(bad["ok"])
            bad = server.affected_tests("demo", changed_paths=["../escape.py"])
            self.assertFalse(bad["ok"])
            bad = server.affected_tests("nope", changed_paths=["pkg/a.py"])
            self.assertFalse(bad["ok"])

class ShadowTests(unittest.TestCase):
    def selection(self, changed="pkg/a.py"):
        return select(BASE, BASE, [{"status": "M", "path": changed}])

    def test_no_escape_and_caught(self):
        report = server._affected_shadow_report(
            self.selection(), ["tests/test_a.py"], "failure")
        self.assertEqual(report["verdict"], "no_escape")
        self.assertEqual(report["caught_failures"], ["tests/test_a.py"])
        self.assertEqual(report["escape_count"], 0)
        self.assertTrue(report["shadow"])
        self.assertFalse(report["affects_behavior"])

    def test_escape_detected_with_suggested_rule(self):
        report = server._affected_shadow_report(
            self.selection(), ["tests/test_other.py"], "failure")
        self.assertEqual(report["verdict"], "escape_detected")
        self.assertEqual(report["escapes"], ["tests/test_other.py"])
        self.assertEqual(report["escape_rate"], 1.0)
        self.assertEqual(report["suggested_rules"][0]["test"],
                         "tests/test_other.py")
        self.assertIn("pkg/a.py", report["suggested_rules"][0]["changed_paths"])

    def test_inconclusive_never_passes(self):
        report = server._affected_shadow_report(
            self.selection(), [], "unknown")
        self.assertTrue(report["verdict"].startswith("inconclusive"))
        report = server._affected_shadow_report(
            self.selection(), [], "failure")
        self.assertEqual(report["verdict"],
                         "inconclusive_no_failed_tests_reported")
        truncated = {**self.selection(), "truncated": True,
                     "omitted_selected": 2}
        report = server._affected_shadow_report(truncated, [], "success")
        self.assertEqual(report["verdict"],
                         "inconclusive_selection_truncated")

    def test_all_selected_cannot_escape_and_invalid_entries(self):
        selection = select(BASE, BASE, [{"status": "M", "path": "pyproject.toml"}])
        report = server._affected_shadow_report(
            selection, ["tests/test_other.py", "not-a-test"], "failure")
        self.assertEqual(report["escape_count"], 0)
        self.assertEqual(report["invalid_failed_entries"], ["not-a-test"])

    def test_period_summary_escape_rate(self):
        good = server._affected_shadow_report(
            self.selection(), ["tests/test_a.py"], "failure")
        bad = server._affected_shadow_report(
            self.selection(), ["tests/test_other.py"], "failure")
        summary = server._affected_shadow_summary([good, bad])
        self.assertEqual(summary["reports"], 2)
        self.assertEqual(summary["escape_count"], 1)
        self.assertEqual(summary["escape_rate"], 0.5)
        self.assertFalse(summary["zero_unexplained_escapes"])
        self.assertTrue(server._affected_shadow_summary([good])
                        ["zero_unexplained_escapes"])

    def test_tool_records_audit_and_changes_nothing(self):
        index, _ = server._index_from_texts(BASE)
        built = {"index": index, "meta": {"skipped": {"too_large": 0}}}
        projects = {"demo": {"path": server.Path("/nonexistent"),
                             "repo": "x/y", "branch": "main"}}
        recorded = []
        with mock.patch.object(server, "PROJECTS", projects), \
                mock.patch.object(server, "_get_affected_index",
                                  lambda p, r: built), \
                mock.patch.object(server, "_all_tracked_files",
                                  lambda p, r: (set(BASE), 0)), \
                mock.patch.object(server, "audit",
                                  lambda *a: recorded.append(a) or True):
            result = server.affected_tests_shadow(
                "demo", changed_paths=["pkg/a.py"],
                ci_failed_tests=["tests/test_other.py"],
                ci_outcome="failure", ci_run_id=123)
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["verdict"], "escape_detected")
        self.assertTrue(result["recorded"])
        self.assertEqual(recorded[0][0], "affected_tests_shadow")
        self.assertIn("escapes=1", recorded[0][3])
        self.assertIn("affected_tests_shadow", server.LOCAL_READ_TOOLS)
        self.assertIn("affected_tests_shadow", server.CORE_TOOLS)
        self.assertEqual(server._required_scope("affected_tests_shadow"),
                         "moory:read")
        bad = server.affected_tests_shadow(
            "demo", changed_paths=["pkg/a.py"], ci_failed_tests=["../x.py"])
        self.assertFalse(bad["ok"])


class LargeProjectSelectionSpeedTests(unittest.TestCase):
    """dv_bot-shaped regression: many dynamic loaders in a deep import
    chain, many tests depending on the chain head. The old selector
    re-walked every loader's dependents per changed path, copied a
    via list per closure node, and deduped reasons by comparing whole
    dicts -- bot.py selection hit the 30s proxy cap. Selection must
    stay complete (uncertainty expands) while reasons stay deduped
    by (changed_path, rule) with shortened via paths."""

    def test_many_dynamic_loaders_deep_chain_selects_fast(self):
        modules, tests = 300, 150
        texts = {"pkg/__init__.py": ""}
        for i in range(modules):
            nxt = f"import pkg.m{i + 1}\n" if i + 1 < modules else ""
            texts[f"pkg/m{i}.py"] = (
                "import importlib\n"
                "importlib.import_module(name)\n" + nxt)
        texts["bot.py"] = "import pkg.m0\n"
        for i in range(tests):
            texts[f"tests/test_{i:03d}.py"] = (
                "import pkg.m0\ndef test_x():\n    pass\n")
        index, _ = server._index_from_texts(texts)
        graph = server._affected_graph([index], set(texts))
        # Union once in the graph: one entry per test, not
        # loaders x tests.
        self.assertEqual(len(graph["dynamic_union"]), tests)
        started = time.monotonic()
        result = server._affected_tests_in_indexes(
            index, index, [{"status": "M", "path": "bot.py"}],
            # Full budget: default 20k trims rendered tests, which
            # is budget behaviour, not selection completeness.
            set(texts), set(texts), maximum_chars=60_000)
        elapsed = time.monotonic() - started
        self.assertLess(elapsed, 10.0, f"selection took {elapsed:.1f}s")
        self.assertEqual(result["selected_count"], tests)
        for item in result["selected_tests"]:
            keys = [(r["changed_path"], r["rule"])
                    for r in item["reasons"]]
            self.assertEqual(len(keys), len(set(keys)), item)
            for reason in item["reasons"]:
                self.assertLessEqual(len(reason["via"]), 5, reason)
        dynamic_reasons = [
            r for item in result["selected_tests"] for r in item["reasons"]
            if r["rule"] == "dynamic_loader_uncertainty"]
        self.assertEqual(len(dynamic_reasons), tests)


class SelectionGateDeadlineTests(unittest.TestCase):
    """2026-12-14 CPU incident: timed-out selections kept running
    server-side and piled up. One at a time, busy is retryable,
    deadline/cancellation stops cooperatively and frees the gate."""

    def _mocked_impl(self, deadline_seconds):
        index, _ = server._index_from_texts(BASE)
        built = {"index": index,
                 "meta": {"skipped": {"too_large": 0},
                          "index_fingerprint": "f" * 64}}
        projects = {"demo": {"path": server.Path("/nonexistent"),
                             "repo": "x/y", "branch": "main"}}
        return mock.patch.multiple(
            server, PROJECTS=projects,
            _AFFECTED_DEADLINE_SECONDS=deadline_seconds,
            _get_affected_index=lambda p, r: built,
            _all_tracked_files=lambda p, r: (set(BASE), 0))

    def test_busy_rejected_retryable_not_queued(self):
        self.assertTrue(server._AFFECTED_GATE.acquire(blocking=False))
        try:
            started = time.monotonic()
            result = server._affected_tests_impl(
                "demo", "", "", ["pkg/a.py"], 20_000)
            self.assertLess(time.monotonic() - started, 2.0)
        finally:
            server._AFFECTED_GATE.release()
        self.assertFalse(result["ok"])
        self.assertEqual(result["error_code"], "affected_busy")
        self.assertTrue(result["retryable"])

    def test_deadline_stops_and_gate_is_released(self):
        with self._mocked_impl(-1.0):
            result = server._affected_tests_impl(
                "demo", "", "", ["pkg/a.py"], 20_000)
            self.assertFalse(result["ok"])
            self.assertEqual(result["error_code"], "affected_timeout")
            self.assertTrue(result["retryable"])
            # Gate freed and deadline cleared: the retry runs.
            with mock.patch.object(server, "_AFFECTED_DEADLINE_SECONDS",
                                   60.0):
                retry = server._affected_tests_impl(
                    "demo", "", "", ["pkg/a.py"], 20_000)
            self.assertTrue(retry["ok"], retry)
        self.assertIsNone(
            getattr(server._AFFECTED_LOCAL, "deadline", None))

    def test_checkpoint_honours_anyio_cancellation(self):
        fake = mock.Mock()
        fake.check_cancelled.side_effect = asyncio.CancelledError
        # Checkpoint only asks anyio inside a gated selection on
        # a worker thread (main-thread check_cancelled blocks).
        def run_checkpoint():
            server._AFFECTED_LOCAL.deadline = time.monotonic() + 60
            try:
                server._affected_checkpoint()
            finally:
                server._AFFECTED_LOCAL.deadline = None
        with mock.patch.object(server, "_anyio_from_thread", fake):
            errors = []
            def capture():
                try:
                    run_checkpoint()
                except BaseException as error:  # noqa: BLE001
                    errors.append(error)
            thread = threading.Thread(target=capture)
            thread.start(); thread.join(10)
            self.assertFalse(thread.is_alive())
            self.assertEqual(len(errors), 1)
            self.assertIsInstance(errors[0], server._AffectedTimeout)
        # On the main thread it is a no-op, not a hang or crash.
        server._affected_checkpoint()

    def test_past_deadline_aborts_selector(self):
        index, _ = server._index_from_texts(BASE)
        server._AFFECTED_LOCAL.deadline = time.monotonic() - 1
        try:
            with self.assertRaises(server._AffectedTimeout):
                server._affected_tests_in_indexes(
                    index, index, [{"status": "M", "path": "pkg/a.py"}],
                    set(BASE), set(BASE))
        finally:
            server._AFFECTED_LOCAL.deadline = None


if __name__ == "__main__":
    unittest.main()
