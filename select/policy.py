"""Persistent two-host selector. The caller must authenticate the source IP.

Pass the actual peer address (or one obtained from a strictly trusted proxy),
never an unchecked forwarding header. Both file paths and their directories
are trusted local configuration. Provision the private DB directory up front.
"""

import hashlib
import ipaddress
import json
import math
import sqlite3
import time
from contextlib import closing

HOSTS = ('203.0.113.10', '203.0.113.11')
TTL = 5 * 3600
FRESH = 15
STREAK = 3
MAX_ROWS = 65536
# Keep expired entries as fallbacks for one additional day, space permitting.
FALLBACK_GRACE = 86400
DB_TIMEOUT = 0.4


def _source(value):
    if not isinstance(value, str) or len(value) > 45 or '%' in value:
        return None
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        return None
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    return str(addr)


def _number(v):
    try:
        return type(v) in (int, float) and math.isfinite(v) and v >= 0
    except OverflowError:  # e.g. a malformed JSON integer too large for float
        return False


def _metrics(path, when):
    empty = ({}, {})
    try:
        with open(path, 'rb') as stream:
            raw = stream.read(8193)
        if len(raw) > 8192:
            return empty
        doc = json.loads(raw)
        if not isinstance(doc, dict):
            return empty
        sampled = doc.get('sampled')
        if not _number(sampled) or not 0 <= when - sampled <= FRESH:
            return empty
        loads = doc.get('loads')
        if not isinstance(loads, dict):
            return empty
        valid = {h: loads[h] for h in HOSTS if _number(loads.get(h))}
        streaks = doc.get('streaks')
        return valid, streaks if isinstance(streaks, dict) else {}
    except (OSError, ValueError, RecursionError):
        return empty


def _decision(source, row, now, metrics):
    """Return (host, must persist this assignment)."""
    loads, streaks = metrics
    old, assigned = row if row else (None, None)
    if old in HOSTS and now < assigned + TTL:
        other = HOSTS[1] if old == HOSTS[0] else HOSTS[0]
        count = streaks.get(old)
        if (now >= assigned and type(count) is int and count >= STREAK
                and old in loads and other in loads
                and loads[old] >= 8 and loads[other] <= 2):
            return other, True
        return old, False
    if not loads:
        return (old if old in HOSTS else None), False
    lowest = min(loads.values())
    tied = [h for h in HOSTS if loads.get(h) == lowest]
    if old in tied:
        return old, True
    # Stable across interpreter restarts; spread new equal-load clients.
    index = hashlib.sha256(source.encode('ascii')).digest()[0] % len(tied)
    return tied[index], True


def _init(db):
    db.execute('''CREATE TABLE IF NOT EXISTS bindings (
        source TEXT PRIMARY KEY, host TEXT NOT NULL, assigned REAL NOT NULL
    ) WITHOUT ROWID''')
    db.execute('CREATE INDEX IF NOT EXISTS by_age ON bindings(assigned)')


def _row(db, source):
    return db.execute('SELECT host, assigned FROM bindings WHERE source=?',
                      (source,)).fetchone()


def choose(source, now=None, dbpath='/var/lib/tk-select/bind.sqlite',
           metpath='/run/tk-sampler/metrics.json'):
    """Return a configured IPv4 string, or None if no reliable selection exists.

    now is an optional UNIX timestamp for deterministic simulation. Storage
    failures (including lock timeout) fail closed: no uncommitted assignment
    is returned. Cleanup is opportunistic on writes, not a per-request job.
    """
    source = _source(source)
    if source is None or (now is not None and not _number(now)):
        return None

    def decide(row):
        stamp = time.time() if now is None else float(now)
        host, change = _decision(source, row, stamp, _metrics(metpath, stamp))
        return stamp, host, change

    try:
        with closing(sqlite3.connect(dbpath, timeout=DB_TIMEOUT,
                                     isolation_level=None)) as db:
            exists = db.execute("SELECT 1 FROM sqlite_master WHERE type='table' "
                                "AND name='bindings'").fetchone()
            _, host, change = decide(_row(db, source) if exists else None)
            if not change:
                return host
            # A different worker may have assigned/switched this source or
            # filled the last slot. Recheck both inputs under the writer lock.
            db.execute('BEGIN IMMEDIATE')
            if not exists:
                _init(db)
            row = _row(db, source)
            stamp, host, change = decide(row)
            if not change:
                db.rollback()
                return host
            db.execute('DELETE FROM bindings WHERE assigned <= ? AND source <> ?',
                       (stamp - TTL - FALLBACK_GRACE, source))
            if row is None:
                if db.execute('SELECT count(*) FROM bindings').fetchone()[0] >= MAX_ROWS:
                    reclaimed = db.execute('''DELETE FROM bindings WHERE source=(
                        SELECT source FROM bindings WHERE assigned <= ?
                        ORDER BY assigned, source LIMIT 1)''', (stamp - TTL,))
                    if not reclaimed.rowcount:
                        db.rollback()
                        return None  # do not evict another unexpired client
                db.execute('INSERT INTO bindings VALUES (?, ?, ?)', (source, host, stamp))
            else:
                db.execute('UPDATE bindings SET host=?, assigned=? WHERE source=?',
                           (host, stamp, source))
            db.commit()
            return host
    except sqlite3.Error:
        return None
