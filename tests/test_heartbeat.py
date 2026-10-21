"""The heartbeat must stop promptly, and must not hang silently.

On 2026-10-21 a cycle sat in a network call for two hours with no output
but ConnectionErrors, and the reboot that followed waited out the whole
900s stop timeout before SIGKILL. Each test runs the real watchdog in a
child process whose main thread is blocked the way that cycle was.
"""
import signal
import subprocess
import sys
import time
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

# A child that imports the heartbeat, sets the phase, and then blocks its
# main thread forever, like the stuck network call did.
CHILD = """
import importlib.util, signal, sys, threading, time
spec = importlib.util.spec_from_file_location("hb", {path!r})
hb = importlib.util.module_from_spec(spec)
spec.loader.exec_module(hb)
signal.signal(signal.SIGTERM, hb._stop)
hb.PHASE = {phase!r}
hb.CYCLE_STARTED = time.time() - {age}
threading.Thread(target=hb._watchdog, args=({deadline},), daemon=True).start()
print("ready", flush=True)
threading.Event().wait()
"""


def spawn(phase, deadline=0, age=0):
    code = CHILD.format(path=str(ROOT / "examples" / "heartbeat.py"),
                        phase=phase, deadline=deadline, age=age)
    p = subprocess.Popen([sys.executable, "-c", code], cwd=ROOT,
                         stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                         text=True)
    assert p.stdout.readline().strip() == "ready"
    return p


class TestHeartbeatStop(unittest.TestCase):
    def tearDown(self):
        if getattr(self, "p", None) and self.p.poll() is None:
            self.p.kill()
        if getattr(self, "p", None):
            self.p.stdout.close()
            self.p.stderr.close()
            self.p.wait()

    def test_stop_mid_cycle_exits_within_seconds(self):
        """A stuck insert, count or delete is safe to abandon."""
        for phase in ("insert", "count", "delete", "backoff"):
            with self.subTest(phase=phase):
                self.p = spawn(phase)
                t0 = time.time()
                self.p.send_signal(signal.SIGTERM)
                self.assertEqual(self.p.wait(timeout=5), 0)
                self.assertLess(time.time() - t0, 3)
                self.p.stdout.close()
                self.p.stderr.close()
                self.p = None

    def test_stop_during_compaction_waits_for_it(self):
        """Killing a compaction once wedged it for a day; that is what the
        900s stop timeout is for, so a stop must still wait here."""
        self.p = spawn("compact")
        self.p.send_signal(signal.SIGTERM)
        time.sleep(3)
        self.assertIsNone(self.p.poll())

    def test_a_cycle_past_its_deadline_exits_nonzero(self):
        """Non-zero, so the hang is visible and systemd starts a fresh one."""
        self.p = spawn("count", deadline=5, age=10)
        self.assertEqual(self.p.wait(timeout=5), 1)
        err = self.p.stderr.read()
        self.assertIn("past the 5s deadline", err)
        # ...and says where it was stuck: the main thread's frame is in it
        self.assertIn("most recent call first", err)
        self.assertIn("wait", err)

    def test_a_cycle_inside_its_deadline_keeps_running(self):
        self.p = spawn("compact", deadline=60, age=10)
        time.sleep(3)
        self.assertIsNone(self.p.poll())


if __name__ == "__main__":
    unittest.main()
