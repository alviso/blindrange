"""A shard stream that ends or fails must always reach its reader.

On 2026-10-21 the public heartbeat sat in one cycle for two hours at zero
CPU with no output. An unordered sharded query reads its shards round
robin, so while the reader waits on one shard's network round trip the
others sit with full queues. A producer that finished or failed in that
window gave up handing over its result after one second, exited, and the
reader later blocked on an empty queue forever.
"""
import threading
import time
import unittest

from blindrange.sharded import _interleave, _prefetch


def slow(n, delay):
    def make():
        for i in range(n):
            time.sleep(delay)
            yield ("slow", i)
    return make


def fast_then(n, end):
    def make():
        for i in range(n):
            yield ("fast", i)
        if end is not None:
            raise end
    return make


def run_with_deadline(fn, deadline):
    """Run fn on a thread; return ("ok", value), ("raised", exc) or
    ("hung", None) if it is still running at the deadline."""
    out = {}

    def target():
        try:
            out["ok"] = fn()
        except BaseException as e:      # noqa: BLE001 - reported back
            out["raised"] = e
    t = threading.Thread(target=target, daemon=True)
    t.start()
    t.join(deadline)
    if t.is_alive():
        return "hung", None
    return ("ok", out["ok"]) if "ok" in out else ("raised", out["raised"])


class TestPrefetchHandover(unittest.TestCase):
    def merged(self, fast_end):
        # Depth 2 so the fast shard's queue is full while the reader waits
        # 1.5s on the slow shard — longer than the old 1s handover.
        streams, stops = [], []
        for make in (slow(5, 1.5), fast_then(3, fast_end)):
            gen, stop = _prefetch(make, depth=2)
            streams.append(gen)
            stops.append(stop)
        try:
            return list(_interleave(streams))
        finally:
            for stop in stops:
                stop()

    def test_an_error_behind_a_full_queue_reaches_the_reader(self):
        how, val = run_with_deadline(
            lambda: self.merged(ConnectionError("node went away")), 30)
        self.assertEqual(how, "raised", "the reader hung on a lost error")
        self.assertIsInstance(val, ConnectionError)

    def test_a_clean_end_behind_a_full_queue_reaches_the_reader(self):
        how, val = run_with_deadline(lambda: self.merged(None), 30)
        self.assertEqual(how, "ok", "the reader hung on a lost end marker")
        self.assertEqual(sum(1 for s, _ in val if s == "fast"), 3)
        self.assertEqual(sum(1 for s, _ in val if s == "slow"), 5)

    def test_stopping_early_still_releases_the_producer(self):
        """The handover must not now block forever the other way: a reader
        that walks away (limit reached) stops the producer."""
        closed = threading.Event()

        def make():
            try:
                for i in range(100):
                    yield i
            finally:
                closed.set()
        gen, stop = _prefetch(make, depth=2)
        next(gen)
        stop()
        self.assertTrue(closed.wait(3), "producer still parked after stop()")


if __name__ == "__main__":
    unittest.main()
