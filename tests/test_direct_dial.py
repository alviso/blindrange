"""A failed QUIC dial must fail quietly, not leave a stray future behind.

aioquic awaits its connected-waiter through asyncio.shield, so a dial
timeout left that future alive and the close then failed it with nobody
reading. Each failed dial printed three lines of "Future exception was
never retrieved", about a hundred an hour on the public heartbeat.
"""
import subprocess
import sys
import unittest
from pathlib import Path

from blindrange import direct

ROOT = Path(__file__).resolve().parents[1]

CHILD = """
import gc, socket, sys, time
from blindrange import direct
def free_udp():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return f"127.0.0.1:{p}"
d = direct.Dialer()
for _ in range(2):
    try:
        d.dial(free_udp(), free_udp(), lambda o: None, timeout=0.5)
    except Exception as e:
        print("failed", type(e).__name__, flush=True)
time.sleep(0.5); gc.collect(); time.sleep(0.5)
"""


@unittest.skipIf(direct.DISABLED, "aioquic not available")
class TestFailedDial(unittest.TestCase):
    def run_child(self, **env):
        import os
        return subprocess.run([sys.executable, "-c", CHILD], cwd=ROOT,
                              capture_output=True, text=True, timeout=60,
                              env={**os.environ, **env})

    def test_failed_dial_leaves_no_unretrieved_future(self):
        p = self.run_child(BR_QUIC_DEBUG="")
        self.assertEqual(p.stdout.count("failed TimeoutError"), 2)
        self.assertNotIn("never retrieved", p.stderr)

    def test_debug_mode_still_reports_it(self):
        p = self.run_child(BR_QUIC_DEBUG="1")
        self.assertIn("quic: dial failed", p.stderr)


if __name__ == "__main__":
    unittest.main()
