"""Active-binding accounting shared by the panel and the selectors.

A binding lives for five hours. "Active" means it was assigned inside that
window. The selector prefers nodes with no active bindings at all, and only
falls back to bandwidth once every node has at least one.
"""
import json
import os
import sqlite3
import time

TTL = 5 * 3600
FRESH = 60


def count_active(db_path, now=None, ttl=TTL):
    """{host: number of bindings assigned within ttl}. Missing table -> {}."""
    now = time.time() if now is None else now
    try:
        db = sqlite3.connect('file:%s?mode=ro' % db_path, uri=True, timeout=0.4)
    except sqlite3.Error:
        return {}
    try:
        rows = db.execute(
            'SELECT host, COUNT(*) FROM bindings WHERE assigned > ? GROUP BY host',
            (now - ttl,)).fetchall()
        return {str(h): int(n) for h, n in rows if h}
    except sqlite3.Error:
        return {}
    finally:
        db.close()


def merge(store, counts, now=None):
    """Merge one reporter's counts into the store, keeping per-host timestamps."""
    now = time.time() if now is None else now
    hosts = store.get('hosts') if isinstance(store, dict) else None
    out = {'hosts': dict(hosts or {})}
    for host, n in (counts or {}).items():
        if not isinstance(host, str) or not isinstance(n, int) or n < 0:
            continue
        out['hosts'][host] = {'count': n, 'ts': now}
    return out


def fresh(store, now=None, max_age=FRESH):
    """{host: count} for entries seen within max_age seconds."""
    now = time.time() if now is None else now
    hosts = store.get('hosts') if isinstance(store, dict) else None
    out = {}
    for host, rec in (hosts or {}).items():
        if not isinstance(rec, dict):
            continue
        ts, n = rec.get('ts'), rec.get('count')
        if isinstance(ts, (int, float)) and isinstance(n, int) and 0 <= now - ts <= max_age:
            out[host] = n
    return out


def load(path):
    try:
        with open(path, encoding='utf-8') as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def save(path, store):
    tmp = path + '.tmp'
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(tmp, 'w', encoding='utf-8') as f:
        json.dump(store, f, separators=(',', ':'))
    os.chmod(tmp, 0o644)
    os.replace(tmp, path)


def _near(tied, metric, weights):
    """Within 10% of the lowest metric, prefer the highest weight."""
    low=min(metric[h] for h in tied)
    near=[h for h in tied if metric[h]<=low*1.10+1e-12]
    if weights:
        top=max(weights.get(h,1) for h in near)
        near=[h for h in near if weights.get(h,1)==top]
    low=min(metric[h] for h in near)
    return [h for h in near if metric[h]==low]


def rank(hosts, util, counts, source, digest, weights=None):
    """Pick a host. Empty nodes first, then lowest utilization, then hash.

    hosts: iterable of candidate host strings (already state/freshness filtered)
    util:  {host: utilization float}
    counts:{host: active binding count} (missing means 0)
    """
    cand = [h for h in hosts if h in util]
    if not cand:
        return None
    empty = [h for h in cand if counts.get(h, 0) == 0]
    pool = empty or cand
    if empty:
        # Spread across empty nodes by current load, hash only exact ties.
        low = min(util[h] for h in pool)
        tied = sorted(h for h in pool if util[h] == low)
    else:
        low = min(counts.get(h, 0) for h in pool)
        tied = sorted(h for h in pool if counts.get(h, 0) == low)
        low = min(util[h] for h in tied)
        tied = sorted(h for h in tied if util[h] == low)
    tied = _near(tied, util, weights)
    if len(tied) == 1:
        return tied[0]
    idx = int.from_bytes(digest(source.encode()).digest()[:8], 'big') % len(tied)
    return tied[idx]


def rank_by_clients(hosts, util, clients, source, digest, weights=None, loads=None):
    """Least connected client IPs first, then least utilized, then hash.

    clients maps host -> distinct client IPs currently connected on service
    ports. Callers must pass a complete map; partial data is not comparable.
    """
    cand = [h for h in hosts if h in util and isinstance(clients.get(h), int)]
    if not cand:
        return None
    low = min(clients[h] for h in cand)
    tied = sorted(h for h in cand if clients[h] == low)
    metric = loads if loads and all(h in loads for h in tied) else util
    tied = _near(tied, metric, weights)
    if len(tied) == 1:
        return tied[0]
    idx = int.from_bytes(digest(source.encode()).digest()[:8], 'big') % len(tied)
    return tied[idx]
