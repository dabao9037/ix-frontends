"""Standalone local sampler. Does not open sockets or spawn processes."""
import json
import math
import os
import tempfile
import time
import uuid
from pathlib import Path

LOCAL, REMOTE = '203.0.113.10', '203.0.113.11'
NIC = Path('/sys/class/net/ens5/statistics')
INPUT = Path(os.environ.get('TK_METRICS_INPUT', '/run/tk-receiver/tk2.json'))
OUTPUT = Path(os.environ.get('TK_METRICS_OUTPUT', '/run/tk-sampler/metrics.json'))
PERIOD, FRESH, GRACE = 5., 12., 1.25


def counters():
    try:
        values = tuple(int((NIC / key).read_text()) for key in ('rx_bytes', 'tx_bytes'))
        return values if min(values) >= 0 else None
    except (OSError, ValueError):
        return None


def local_load(before, after, elapsed):
    if before is None or after is None or not 3 <= elapsed <= 7:
        return None
    rx, tx = (b-a for a, b in zip(before, after))
    return max(rx, tx)*8/(elapsed*1_000_000) if min(rx, tx) >= 0 else None


def fresh(obj, now):
    try:
        if not isinstance(obj, dict) or obj.keys() != {'boot','seq','ts','received','rx_mbps','tx_mbps'}:
            return False
        if not isinstance(obj['boot'], str) or uuid.UUID(obj['boot']).version != 4 or str(uuid.UUID(obj['boot'])) != obj['boot']:
            return False
        if type(obj['seq']) is not int or obj['seq'] < 1:
            return False
        for key in ('ts','received','rx_mbps','tx_mbps'):
            v = obj[key]
            if type(v) not in (int, float) or not math.isfinite(v) or v < 0:
                return False
        return all(0 <= now-obj[k] <= FRESH for k in ('ts','received'))
    except (ValueError, OverflowError):
        return False


def read_input():
    try:
        with INPUT.open('rb') as stream:
            raw = stream.read(4097)
        return json.loads(raw) if len(raw) <= 4096 else None
    except (OSError, ValueError, RecursionError):
        return None


class Windows:
    def __init__(self):
        self.boot = None
        self.seq = 0
        self.ts = 0.
        self.retired = {}
        self.streaks = {LOCAL: 0, REMOTE: 0}

    def document(self, local, obj, wall, mono):
        # Keep the high-water mark even after a miss. A duplicate is usable for
        # initial selection while fresh, but cannot advance/retain a streak.
        self.retired = {b:t for b,t in self.retired.items() if t >= mono}
        remote, distinct, consecutive = None, False, False
        if fresh(obj, wall) and obj['boot'] not in self.retired:
            boot, seq, ts = obj['boot'], obj['seq'], obj['ts']
            same_boot = boot == self.boot
            if not same_boot:
                if self.boot is not None:
                    self.retired[self.boot] = mono + FRESH
                self.boot, self.seq, self.ts = boot, 0, 0.
            if seq >= self.seq:
                remote = max(obj['rx_mbps'], obj['tx_mbps'])
            if seq > self.seq:
                distinct = True
                consecutive = same_boot and seq == self.seq+1 and 3 <= ts-self.ts <= 7
                self.seq, self.ts = seq, ts
        loads = {LOCAL:local, REMOTE:remote}
        for a,b in ((LOCAL, REMOTE), (REMOTE, LOCAL)):
            if distinct and loads[a] is not None and loads[b] is not None and loads[a]>=8 and loads[b]<=2:
                self.streaks[a] = (self.streaks[a] if consecutive else 0) + 1
            else:
                self.streaks[a] = 0
        return dict(sampled=wall, loads=loads, streaks=self.streaks.copy())


def await_input(state, deadline, read=read_input, mono=time.monotonic, wall=time.time, sleep=time.sleep):
    # An agent write just after our 5s tick should not look like packet loss.
    # Poll only within a bounded grace period; keep the NIC cadence independent.
    while True:
        obj = read()
        if fresh(obj, wall()) and obj['boot'] not in state.retired and (obj['boot'] != state.boot or obj['seq'] > state.seq):
            return obj
        remaining = deadline - mono()
        if remaining <= 0:
            return obj
        sleep(min(.1, remaining))


def publish(doc, path=OUTPUT):
    # Private temporary file in the same trusted (non-world-writable) directory.
    tmp = None
    try:
        with tempfile.NamedTemporaryFile(mode='w', dir=path.parent, delete=False) as f:
            tmp = f.name
            json.dump(doc, f, allow_nan=False, separators=(',', ':'))
            f.flush()
            os.fchmod(f.fileno(), 0o644)
        os.replace(tmp, path)
        tmp = None
    finally:
        if tmp is not None:
            os.unlink(tmp)


def run():
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    state = Windows()
    before, then = counters(), time.monotonic()
    # Preserve a fresh handover sample while the first network window fills.
    # The in-process streaks start at zero; stale files expire in the selector.
    if not OUTPUT.is_file():
        publish(state.document(None, None, time.time(), then))
    due = then + PERIOD
    while True:
        time.sleep(max(0., due-time.monotonic()))
        after, now = counters(), time.monotonic()
        load = local_load(before, after, now-then)
        before, then = after, now
        due += (1 + math.floor(max(0., now-due)/PERIOD))*PERIOD
        obj = await_input(state, now+GRACE)
        finish = time.monotonic()
        if finish-now > 2:  # collector stalled after taking the local snapshot
            load = None
        publish(state.document(load, obj, time.time(), finish))


if __name__ == '__main__':
    run()
