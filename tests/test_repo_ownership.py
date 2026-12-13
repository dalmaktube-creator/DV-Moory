"""Repository ownership regression (transfer + update).

Owner pain: after the real transfer every repo under
/srv/moory/repos was root-owned (clones ran as root), so Moory could
not use Git at all, yet the transfer had declared success. Transfer
must repair ownership after clone/restore and prove Git works as
moory for every registered project before success; an update must
repair already-broken ownership by itself.
"""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_transfer_bundle as tb

transfer = tb.transfer
ROOT = Path(__file__).resolve().parents[1]
TRANSFER = (ROOT / "scripts/transfer.py").read_text(encoding="utf-8")
UPDATE = (ROOT / "scripts/update.sh").read_text(encoding="utf-8")
HEALTHCHECK = (ROOT / "scripts/healthcheck.sh").read_text(encoding="utf-8")


def make_layout(base: Path, *, with_repo=True) -> transfer.Layout:
    layout = transfer.Layout(prefix=base)
    cfg = layout.p("srv/moory/config/projects.json")
    cfg.parent.mkdir(parents=True, exist_ok=True)
    cfg.write_text(json.dumps(
        {"demo": {"repo": "owner/demo", "branch": "main",
                  "path": "/srv/moory/repos/demo"}}))
    env = layout.p("etc/moory/install.env")
    env.parent.mkdir(parents=True, exist_ok=True)
    env.write_text("MOORY_ROOT=/srv/moory\n")
    if with_repo:
        repo = layout.p("srv/moory/repos/demo")
        repo.mkdir(parents=True)
        subprocess.run(["git", "init", "-q", "-b", "main", str(repo)],
                       check=True)
        subprocess.run(["git", "-C", str(repo), "config",
                        "user.email", "t@example.org"], check=True)
        subprocess.run(["git", "-C", str(repo), "config",
                        "user.name", "T"], check=True)
        (repo / "README.md").write_text("demo\n")
        subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
        subprocess.run(["git", "-C", str(repo), "commit", "-qm", "init"],
                       check=True)
    return layout


class RepairAndVerifyTests(unittest.TestCase):
    def test_healthy_registered_repo_passes(self):
        with tempfile.TemporaryDirectory() as tmp:
            layout = make_layout(Path(tmp))
            self.assertEqual(
                transfer.repair_and_verify_repos(layout), ["demo"])

    def test_missing_repo_is_a_loud_failure_not_success(self):
        with tempfile.TemporaryDirectory() as tmp:
            layout = make_layout(Path(tmp), with_repo=False)
            with self.assertRaises(transfer.TransferError) as ctx:
                transfer.repair_and_verify_repos(layout)
            self.assertIn("demo", str(ctx.exception))
            self.assertIn("not", str(ctx.exception))

    def test_broken_git_dir_is_a_loud_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            layout = make_layout(Path(tmp), with_repo=False)
            (layout.p("srv/moory/repos/demo/.git")).mkdir(parents=True)
            with self.assertRaises(transfer.TransferError) as ctx:
                transfer.repair_and_verify_repos(layout)
            self.assertIn("demo", str(ctx.exception))

    def test_chown_tree_never_follows_symlinks(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            outside = base / "outside.txt"
            outside.write_text("keep\n")
            tree = base / "repos"
            (tree / "demo").mkdir(parents=True)
            (tree / "demo/file.txt").write_text("x\n")
            (tree / "demo/link").symlink_to(outside)
            calls = []
            real_lstat = Path.lstat
            def fake_lstat(self):
                st = real_lstat(self)
                return mock.Mock(st_uid=st.st_uid + 1, st_gid=st.st_gid)
            with mock.patch.object(Path, "lstat", fake_lstat), \
                    mock.patch.object(
                        transfer.os, "chown",
                        lambda p, u, g, follow_symlinks=True:
                            calls.append((Path(p), follow_symlinks))):
                transfer._chown_tree(tree, os.getuid(), os.getgid())
            self.assertTrue(calls)
            self.assertTrue(all(not follow for _, follow in calls))
            self.assertIn(tree / "demo/link", [p for p, _ in calls])


class WiringTests(unittest.TestCase):
    def test_receive_verifies_before_freeze_and_before_activation(self):
        clone = TRANSFER.index("clone_projects(layout, manifest)")
        verify = TRANSFER.index("verified = repair_and_verify_repos(layout)")
        freeze = TRANSFER.index("Asking the old server to freeze")
        self.assertLess(clone, verify)
        self.assertLess(verify, freeze)
        final = TRANSFER.index('apply_bundle(layout, manifest, payload, '
                               'state="verified")')
        activate = TRANSFER.index(
            "activate_with_retry(layout, manifest)", final)
        self.assertLess(final, TRANSFER.index(
            "repair_and_verify_repos(layout)", final))
        self.assertLess(TRANSFER.index(
            "repair_and_verify_repos(layout)", final), activate)

    def test_finish_checklist_includes_git_health(self):
        self.assertIn('checks["repo_git_health"]', TRANSFER)

    def test_update_repairs_misowned_repos(self):
        self.assertIn("repair_repo_ownership", UPDATE)
        self.assertIn('find "$ROOT/repos"', UPDATE)
        self.assertIn("chown -h moory:moory", UPDATE)
        self.assertIn("repository ownership could not be repaired",
                      UPDATE)

    def test_healthcheck_self_heals_on_first_fixed_update(self):
        # The running updater is still the old copy; the healthcheck
        # installed from the downloaded source is what repairs repos
        # ownership during that first fixed update.
        self.assertIn("repos_misowned", HEALTHCHECK)
        self.assertIn("chown -h moory:moory", HEALTHCHECK)


if __name__ == "__main__":
    unittest.main()
