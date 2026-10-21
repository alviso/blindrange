"""Synthetic traffic, so the public network is visibly doing something.

A demo network with no users looks identical to a broken one. This writes,
queries and deletes in a loop so the live figures on
blindrange.dev move — and so the whole path stays continuously exercised
rather than only when someone remembers to run a benchmark.

IT IS SYNTHETIC AND MUST ALWAYS BE LABELLED AS SUCH. On a site whose entire
argument is that the disclosures are honest, presenting traffic we generate
ourselves as evidence of adoption would be the one lie that discredits
everything else on the page. The status server marks it, the homepage says
it in the panel, and this docstring exists so nobody removes those later
thinking they are clutter.

What it is genuinely good for:

  * liveness — a network that is writing, reading and deleting right now is
    provably not a screenshot
  * exercise — every cycle runs the real path (tokens, replication, dyadic
    index, tombstones, compaction), so breakage shows up in hours rather
    than the next time someone demos
  * honest cost — it churns, so the storage curve stays flat instead of
    climbing forever, and the token spend is visible

Each cycle inserts N records, counts them, and deletes them. Compaction —
the part that actually reclaims space — runs every few cycles rather than
every one, because on the live network inserting 25,000 records took 11s
and compacting them took 565s. Net storage stays flat; what it consumes is
bandwidth, CPU and write capacity.

Every TWO cycles, not five. Five was cheaper per cycle and much more
expensive when it mattered: a day of skipped compactions left 333,000
tombstoned rows, the delete phase went from ~20s to 481s because finding
live rows meant walking past all of them, and the catch-up compaction
needed 2.78 GB of RAM. Tombstone backlog does not hurt in proportion to
its size.

  python3 examples/heartbeat.py --records 5000
  python3 examples/heartbeat.py --records 2000 --once
"""
import argparse
import faulthandler
import os
import random
import signal
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from blindrange import Owner  # noqa: E402

STOP = False
# What the main thread is doing, and since when. The watchdog reads these
# from its own thread, because the main thread is exactly the one that can
# be stuck: on 2026-10-21 a cycle sat in a network call for two hours,
# printing only ConnectionErrors, and the stop that followed waited out the
# full 900s TimeoutStopSec and ended in SIGKILL anyway.
PHASE = "idle"
CYCLE_STARTED = None


def _stop(*_):
    global STOP
    STOP = True
    if PHASE == "compact":
        print("  compaction in flight: finishing it, then stopping", flush=True)
    else:
        print(f"  stopping (in {PHASE})", flush=True)


def _watchdog(deadline):
    """Leave promptly when stopped, and leave loudly when a cycle hangs.

    Only compaction is worth waiting for — that is what TimeoutStopSec=900
    protects. Insert, count and delete are safe to abandon: the next cycle
    counts and deletes whatever is there, and an abandoned insert costs at
    most one cycle of rows. Waiting for them made a two-hour hang look like
    a fifteen-minute shutdown.

    The deadline catches the hang itself. A cycle past it exits non-zero
    and systemd (Restart=always) starts a fresh process, so a wedge costs
    one deadline instead of silently lasting until someone looks. Even in
    compaction: an epoch left unsealed is resumed on the next start.
    os._exit, because the stuck main thread can't be unwound from here.
    """
    while True:
        time.sleep(1)
        if STOP and PHASE not in ("idle", "compact"):
            print(f"  stopped mid-cycle (in {PHASE})", flush=True)
            os._exit(0)
        started = CYCLE_STARTED
        if deadline and started and time.time() - started > deadline:
            print(f"  cycle stuck in {PHASE} for "
                  f"{time.time() - started:.0f}s, past the {deadline:.0f}s "
                  f"deadline — exiting so a fresh process takes over",
                  file=sys.stderr, flush=True)
            # Where it was stuck, before the evidence dies with the process.
            # The 2026-10-21 hang left nothing to read but its silence.
            faulthandler.dump_traceback(file=sys.stderr, all_threads=True)
            os._exit(1)


def cycle(owner, n, field="ts", compact=False, insert=True,
          drain_limit=None):
    """Insert, read, delete, and — periodically — compact.

    Compaction is deliberately NOT every cycle. Measured on the live
    network: 11s to insert 25,000 records and 565s to compact them, so
    compacting each time turns a heartbeat into a compaction stress test
    that is idle 94% of the time. Tombstones are cheap and the space comes
    back on the next sweep, so amortising it keeps the traffic steady and
    the storage curve still flat.
    """
    global PHASE
    rng = random.Random()
    t = {}
    t["insert"] = 0.0
    if insert:
        PHASE = "insert"
        rows = [{"ts": rng.randrange(2_592_000),
                 "m": f"hb {rng.randrange(1 << 30)}"} for _ in range(n)]
        t0 = time.time()
        owner.insert_many(rows)
        owner.drain()
        t["insert"] = time.time() - t0

    # Full range, so the number logged is meaningful every time. A random
    # window looked fine and quietly reported "0 matched", which reads as a
    # broken read path rather than an unlucky range.
    PHASE = "count"
    t0 = time.time()
    t["matched"] = owner.count(field, 0, (1 << 22) - 1)
    t["query"] = time.time() - t0

    PHASE = "delete"
    t0 = time.time()
    rids = [r["_rid"] for r in owner.query_stream(
        [{"field": field, "lo": 0, "hi": (1 << 22) - 1}],
        limit=drain_limit or n)]
    for i in range(0, len(rids), 2000):
        owner.delete_many(rids[i:i + 2000])
    t["delete"] = time.time() - t0

    # Compaction is what actually reclaims the space. Without it eventually,
    # this would be a slow storage leak dressed up as a heartbeat.
    t["compact"] = 0.0
    if compact:
        PHASE = "compact"
        t0 = time.time()
        owner.compact()
        t["compact"] = time.time() - t0
    return t


def main():
    ap = argparse.ArgumentParser(description="synthetic load for the demo network")
    ap.add_argument("--state", default=os.path.expanduser("~/.blindrange/heartbeat.brdb"))
    ap.add_argument("--passphrase", default=os.environ.get("BR_HB_PASS", "heartbeat"))
    ap.add_argument("--bootstrap", default="127.0.0.1:7501")
    ap.add_argument("--secret", default="blindrange-public")
    ap.add_argument("--issuer", default="https://tokens.blindrange.dev")
    ap.add_argument("--account", default=os.environ.get("BR_ACCOUNT", ""))
    ap.add_argument("--records", type=int, default=5_000,
                    help="records per cycle")
    ap.add_argument("--compact-every", type=int, default=2,
                    help="reclaim space every N cycles (0 = never)")
    ap.add_argument("--shards", type=int, default=1,
                    help="spread the load across N independent databases. "
                         "Compaction rewrites an epoch in memory, and this "
                         "workload is the one that proved it: 333,000 rows "
                         "took 2.78 GB. With >1 the --state path is a "
                         "DIRECTORY.")
    ap.add_argument("--pause", type=float, default=30.0,
                    help="seconds between cycles")
    ap.add_argument("--once", action="store_true")
    ap.add_argument("--cycle-deadline", type=float, default=1800.0,
                    help="seconds a cycle may run before the process exits "
                         "for a fresh start (0 = never). Twice the slowest "
                         "compaction seen (801s)")
    a = ap.parse_args()

    global PHASE, CYCLE_STARTED
    signal.signal(signal.SIGTERM, _stop)
    signal.signal(signal.SIGINT, _stop)
    threading.Thread(target=_watchdog, args=(a.cycle_deadline,),
                     daemon=True).start()

    PHASE = "startup"

    schema = {"ts": {"type": "int", "bits": 22, "leaf_width": 4096}}
    if a.shards > 1:
        from blindrange.sharded import ShardedOwner
        if os.path.exists(os.path.join(a.state, "shards.json")):
            owner = ShardedOwner.open(a.state, a.passphrase,
                                      bootstrap=[a.bootstrap])
        else:
            owner = ShardedOwner.create(a.state, a.passphrase, schema,
                                        bootstrap=[a.bootstrap],
                                        shards=a.shards,
                                        network_secret=a.secret)
    elif os.path.exists(a.state):
        owner = Owner.open(a.state, a.passphrase, bootstrap=[a.bootstrap])
    else:
        owner = Owner.create(a.state, a.passphrase, schema,
                             bootstrap=[a.bootstrap], network_secret=a.secret)
    if a.account:
        owner.configure_tokens(a.issuer, a.account)
    PHASE = "idle"

    print(f"heartbeat: {a.records:,} records per cycle, {a.pause}s pause — "
          f"SYNTHETIC traffic, label it as such wherever it is shown",
          flush=True)
    cycles = 0
    # Rows inserted but not yet confirmed deleted. The one invariant a
    # load generator must never break: a failure mode must not become an
    # insert treadmill. A wedged compaction once turned "retry the cycle"
    # into +5,000 records every six minutes for nine hours — 27 million
    # junk keys on volunteers' disks — because the insert ran uncondition-
    # ally at the top of every retry. Past three cycles of backlog, this
    # stops adding and only drains.
    backlog = 0
    while not STOP:
        try:
            due = a.compact_every and (cycles + 1) % a.compact_every == 0
            # Announce the cycle before running it. Printing only on
            # completion made a slow compaction indistinguishable from a
            # hang — the process sat at 0% CPU with no output and looked
            # dead when it was working.
            draining = backlog >= a.records * 3
            print(f"  cycle {cycles + 1} starting"
                  f"{' (compaction due)' if due else ''}"
                  f"{f' (DRAINING backlog {backlog:,}, no insert)' if draining else ''}"
                  f"…", flush=True)
            if not draining:
                backlog += a.records
            CYCLE_STARTED = time.time()
            t = cycle(owner, a.records, compact=due, insert=not draining,
                      drain_limit=a.records * 5 if draining else None)
            backlog = 0
            cycles += 1
            CYCLE_STARTED, PHASE = None, "idle"
            print(f"  cycle {cycles}: insert {t['insert']:.0f}s "
                  f"({a.records / max(t['insert'], 1e-9):,.0f}/s) · "
                  f"count {t['query']:.1f}s ({t['matched']:,} matched) · "
                  f"delete {t['delete']:.0f}s"
                  + (f" · compact {t['compact']:.0f}s" if t['compact'] else ""),
                  flush=True)
        except Exception as e:
            # Never die on one bad cycle: this runs unattended, and a
            # transient network fault should cost one cycle, not the
            # heartbeat. Say what happened, wait longer, carry on.
            print(f"  cycle failed: {type(e).__name__}: {str(e)[:160]}",
                  file=sys.stderr, flush=True)
            if "compaction is already in flight" in str(e):
                # This trail has exactly one writer — us — so an unsealed
                # epoch is always our own corpse, and resuming it is the
                # fix, not a risk. Left unresumed, every retry fails the
                # same way forever.
                try:
                    print("  resuming the abandoned compaction…", flush=True)
                    PHASE = "compact"
                    owner.compact(resume=True)
                except Exception as e2:
                    print(f"  resume failed too: {type(e2).__name__}: "
                          f"{str(e2)[:120]}", file=sys.stderr, flush=True)
            CYCLE_STARTED, PHASE = None, "backoff"
            time.sleep(min(a.pause * 4, 300))
            PHASE = "idle"
            continue
        if a.once:
            break
        for _ in range(int(a.pause)):
            if STOP:
                break
            time.sleep(1)
    print(f"  stopped after {cycles} cycle(s)", flush=True)


if __name__ == "__main__":
    main()
