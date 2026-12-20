"""Freeze / owner take-back logic tests (pure, run anywhere).

Run: python3 -m unittest discover -s desktop-worker/tests
"""
import sys
import unittest
from pathlib import Path

BASE = Path(__file__).resolve().parents[1] / "source"
sys.path.insert(0, str(BASE / "src"))
sys.path.insert(0, str(BASE / "lab-worker"))
import desktop_freeze as fz
import worker_settings as ws

LBUTTONDOWN = 0x0201
LBUTTONUP = 0x0202
MOUSEMOVE = 0x0200
MOUSEWHEEL = 0x020A
KEYDOWN = fz.WM_KEYDOWN
KEYUP = fz.WM_KEYUP
VK_CTRL, VK_ALT, VK_F, VK_A = 0x11, 0xA4, 0x46, 0x41


class ClassificationTests(unittest.TestCase):
    def test_injected_flags(self):
        self.assertTrue(fz.is_injected_mouse(fz.LLMHF_INJECTED))
        self.assertTrue(fz.is_injected_mouse(fz.LLMHF_LOWER_IL_INJECTED))
        self.assertFalse(fz.is_injected_mouse(0))
        self.assertTrue(fz.is_injected_key(fz.LLKHF_INJECTED))
        self.assertFalse(fz.is_injected_key(0x20))  # Alt-down is not injected


class FreezeStateTests(unittest.TestCase):
    def setUp(self):
        self.events = []
        self.c = fz.FreezeController(on_change=self.events.append)

    def test_idle_owner_input_passes_and_never_freezes(self):
        self.assertFalse(self.c.handle_mouse(LBUTTONDOWN, 0))
        self.assertFalse(self.c.handle_key(KEYDOWN, VK_A, 0))
        self.assertFalse(self.c.frozen)
        self.assertEqual(self.events, [])

    def test_injected_input_never_freezes_during_job(self):
        self.c.begin_job()
        self.assertFalse(self.c.handle_mouse(LBUTTONDOWN, fz.LLMHF_INJECTED))
        self.assertFalse(self.c.handle_key(KEYDOWN, VK_A, fz.LLKHF_INJECTED))
        self.assertFalse(self.c.frozen)
        self.c.end_job()

    def test_physical_click_freezes_and_is_swallowed(self):
        self.c.begin_job()
        self.assertTrue(self.c.handle_mouse(LBUTTONDOWN, 0))  # swallowed
        self.assertTrue(self.c.frozen)
        self.assertEqual(self.events, [True])
        with self.assertRaises(fz.FrozenError) as ctx:
            self.c.check_input_allowed()
        self.assertEqual(ctx.exception.code, "FROZEN")
        # While frozen the owner's own input passes through.
        self.assertFalse(self.c.handle_mouse(LBUTTONDOWN, 0))
        self.assertFalse(self.c.handle_key(KEYDOWN, VK_A, 0))
        self.c.end_job()

    def test_physical_key_and_wheel_freeze(self):
        self.c.begin_job()
        self.assertTrue(self.c.handle_key(KEYDOWN, VK_A, 0))
        self.assertTrue(self.c.frozen)
        self.assertTrue(self.c.resume())
        self.assertFalse(self.c.frozen)
        self.assertTrue(self.c.handle_mouse(MOUSEWHEEL, 0))
        self.assertTrue(self.c.frozen)
        self.c.end_job()

    def test_resume_button_and_shortcut(self):
        self.c.begin_job()
        self.c.handle_mouse(LBUTTONDOWN, 0)
        self.assertTrue(self.c.resume("button"))
        self.assertFalse(self.c.resume("button"))  # already resumed
        # Freeze again, then Ctrl+Alt+F resumes and is swallowed.
        self.c.handle_mouse(LBUTTONDOWN, 0)
        self.assertFalse(self.c.handle_key(KEYDOWN, VK_CTRL, 0))
        self.assertFalse(self.c.handle_key(KEYDOWN, VK_ALT, 0))
        self.assertTrue(self.c.handle_key(KEYDOWN, VK_F, 0))
        self.assertFalse(self.c.frozen)
        self.assertEqual(self.events, [True, False, True, False])
        self.c.end_job()

    def test_ctrl_alt_f_to_freeze_does_not_instantly_resume(self):
        self.c.begin_job()
        # Ctrl press itself freezes (swallowed); Alt and F then pass
        # while frozen but must not count as the resume shortcut.
        self.assertTrue(self.c.handle_key(KEYDOWN, VK_CTRL, 0))
        self.assertTrue(self.c.frozen)
        self.assertFalse(self.c.handle_key(KEYDOWN, VK_ALT, 0))
        self.assertFalse(self.c.handle_key(KEYDOWN, VK_F, 0))
        self.assertTrue(self.c.frozen)
        # After releasing both modifiers the shortcut resumes.
        self.c.handle_key(KEYUP, VK_F, 0)
        self.c.handle_key(KEYUP, VK_ALT, 0)
        self.c.handle_key(KEYUP, VK_CTRL, 0)
        self.c.handle_key(KEYDOWN, VK_CTRL, 0)
        self.c.handle_key(KEYDOWN, VK_ALT, 0)
        self.assertTrue(self.c.handle_key(KEYDOWN, VK_F, 0))
        self.assertFalse(self.c.frozen)
        self.c.end_job()

    def test_disabled_never_freezes_and_disabling_resumes(self):
        c = fz.FreezeController(enabled=False)
        c.begin_job()
        self.assertFalse(c.handle_mouse(LBUTTONDOWN, 0))
        self.assertFalse(c.frozen)
        c.end_job()
        self.c.begin_job()
        self.c.handle_mouse(LBUTTONDOWN, 0)
        self.assertTrue(self.c.frozen)
        self.c.set_enabled(False)
        self.assertFalse(self.c.frozen)
        self.c.end_job()

    def test_nested_jobs_refcount(self):
        self.c.begin_job()
        self.c.begin_job()
        self.c.end_job()
        self.assertTrue(self.c.handle_mouse(LBUTTONDOWN, 0))
        self.c.end_job()
        self.assertEqual(self.c.active, 0)


class PhysicalMoveTests(unittest.TestCase):
    def setUp(self):
        self.events = []
        self.releases = []
        self.c = fz.FreezeController(
            on_change=self.events.append,
            release_buttons=lambda: self.releases.append(1))

    def test_idle_physical_move_passes(self):
        self.assertFalse(self.c.handle_mouse(MOUSEMOVE, 0, 500, 400))
        self.assertFalse(self.c.frozen)

    def test_physical_move_during_job_freezes_swallows_releases(self):
        self.c.begin_job()
        # Worker cursor last seen at (700, 300) via injected move.
        self.assertFalse(self.c.handle_mouse(
            MOUSEMOVE, fz.LLMHF_INJECTED, 700, 300))
        # Owner cursor enters the VM window far away: freeze at once.
        self.assertTrue(self.c.handle_mouse(MOUSEMOVE, 0, 120, 900))
        self.assertTrue(self.c.frozen)
        self.assertEqual(self.events, [True])
        self.assertEqual(self.releases, [1])  # drag button released
        # While frozen owner moves pass through untouched.
        self.assertFalse(self.c.handle_mouse(MOUSEMOVE, 0, 200, 800))
        self.c.end_job()

    def test_jitter_move_swallowed_without_freeze_then_real_move(self):
        self.c.begin_job()
        self.c.handle_mouse(MOUSEMOVE, fz.LLMHF_INJECTED, 700, 300)
        # Within threshold: swallowed so cursor cannot jump, no freeze.
        self.assertTrue(self.c.handle_mouse(MOUSEMOVE, 0, 702, 301))
        self.assertFalse(self.c.frozen)
        self.assertEqual(self.releases, [])
        # Cumulative real movement away from Worker cursor freezes.
        self.assertTrue(self.c.handle_mouse(MOUSEMOVE, 0, 720, 300))
        self.assertTrue(self.c.frozen)
        self.assertEqual(self.releases, [1])
        self.c.end_job()

    def test_injected_moves_never_freeze_and_update_anchor(self):
        self.c.begin_job()
        for x in range(0, 1000, 50):
            self.assertFalse(self.c.handle_mouse(
                MOUSEMOVE, fz.LLMHF_INJECTED, x, 300))
        self.assertFalse(self.c.frozen)
        # Anchor followed the Worker to (950, 300): jitter there is safe.
        self.assertTrue(self.c.handle_mouse(MOUSEMOVE, 0, 951, 300))
        self.assertFalse(self.c.frozen)
        self.c.end_job()

    def test_physical_move_without_known_cursor_freezes(self):
        self.c.begin_job()
        self.assertTrue(self.c.handle_mouse(MOUSEMOVE, 0, 10, 10))
        self.assertTrue(self.c.frozen)
        self.assertEqual(self.releases, [1])
        self.c.end_job()

    def test_noted_synthetic_target_anchors_before_hook_event(self):
        # Fast batch: executor notes each target before SendInput, so
        # even if the hook has not seen the injected move yet, jitter
        # around the real target does not freeze and a real owner
        # move far from it still does.
        self.c.begin_job()
        for x in range(280, 280 + 8 * 256, 8):
            self.c.note_synthetic_move(x, 300)
        self.assertFalse(self.c.frozen)
        self.assertTrue(self.c.handle_mouse(MOUSEMOVE, 0, 2322, 301))
        self.assertFalse(self.c.frozen)
        self.assertTrue(self.c.handle_mouse(MOUSEMOVE, 0, 120, 900))
        self.assertTrue(self.c.frozen)
        self.c.end_job()

    def test_click_freeze_also_releases_buttons_once(self):
        self.c.begin_job()
        self.assertTrue(self.c.handle_mouse(LBUTTONDOWN, 0, 700, 300))
        self.assertEqual(self.releases, [1])
        self.c.end_job()


class SettingsTests(unittest.TestCase):
    def test_freeze_enabled_defaults_on_and_clamps(self):
        self.assertIs(ws.defaults()["freeze_enabled"], True)
        self.assertIs(ws.clamp({})["freeze_enabled"], True)
        self.assertIs(ws.clamp({"freeze_enabled": False})["freeze_enabled"],
                      False)
        # Non-bool values fall back to the safe default (on).
        self.assertIs(ws.clamp({"freeze_enabled": 0})["freeze_enabled"], True)
        self.assertIs(ws.apply_preset("fast")["freeze_enabled"], True)


if __name__ == "__main__":
    unittest.main()
