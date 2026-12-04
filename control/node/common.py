"""Trusted path constants and bounded, atomic snapshot I/O (Linux)."""
from contextlib import contextmanager, closing
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import sqlite3
import stat
import tempfile
import uuid

import errno
import socket
import sys

# BEGIN shared Linux TCP sampler
MAX_PEERS, MAX_PORT_PAIRS = 128, 512
METRICS_MAX_BODY = 32 * 1024
_TCP_MAPPED = b'\0' * 10 + b'\xff\xff'
_TCP_ZERO4 = bytes(4)
_TCP_ZERO6 = bytes(16)


def _tcp_endpoint(text, width):
    host, sep, port = text.partition(':')
    if (not sep or len(host) != 2 * width or not re.fullmatch(r'[0-9A-Fa-f]+', host)
            or not re.fullmatch(r'[0-9A-Fa-f]{4}', port)):
        raise ValueError('invalid proc TCP endpoint')
    raw = bytes.fromhex(host)
    # Linux prints host-endian 32-bit words, even in the IPv6 table.
    if sys.byteorder == 'little':
        raw = b''.join(raw[i:i + 4][::-1] for i in range(0, width, 4))
    return raw, int(port, 16)


def _tcp_ip(raw):
    return raw[12:] if raw.startswith(_TCP_MAPPED) else raw


def _tcp_nonloop(raw):
    return (raw != _TCP_ZERO4 and raw[0] != 127) if len(raw) == 4 else raw not in (_TCP_ZERO6, bytes(15) + b'\1')


def _tcp_table(stream, width, record):
    hdr = stream.readline().split()
    if (len(hdr) < 4 or hdr[:2] != ['sl', 'local_address']
            or hdr[2] not in ('rem_address', 'remote_address') or hdr[3] != 'st'):
        raise ValueError('invalid proc TCP header')
    exact, wild, mapped_wild, established = set(), set(), set(), []
    for line in stream:
        row = line.split()
        if len(row) < 4 or not re.fullmatch(r'[0-9A-Fa-f]{2}', row[3]):
            raise ValueError('invalid proc TCP row')
        if row[3].upper() not in ('0A', '01'):
            continue
        addr, port = _tcp_endpoint(row[1], width)
        peer, _ = _tcp_endpoint(row[2], width)
        if row[3].upper() == '0A':
            if addr in (_TCP_ZERO4, _TCP_ZERO6):
                wild.add(port)
            elif addr == _TCP_MAPPED + _TCP_ZERO4:
                mapped_wild.add(port)
            else:
                exact.add((addr, port))
        else:
            peer = _tcp_ip(peer)
            if _tcp_nonloop(_tcp_ip(addr)) and _tcp_nonloop(peer):
                established.append((addr, port, peer))
    count = 0
    for addr, port, peer in established:
        if port in wild or (addr, port) in exact or (port in mapped_wild and addr.startswith(_TCP_MAPPED)):
            count += 1
            if not port:
                raise ValueError('invalid local port')
            record(peer, port)
    return count


def tcp_counts(proc_net=Path('/proc/net')):
    """Read both tables or omit both counts; never turn an error into zero."""
    # Count every qualifying socket and distinct peer, even beyond the detail
    # budget. Keep bounded detail for first-seen peers. If a new port cannot
    # fit, omit that *whole* peer (never publish a misleading subtotal).
    sources, details, pairs = set(), {}, 0
    def record(peer, port):
        nonlocal pairs
        if peer not in sources:
            sources.add(peer)
            if len(details) < MAX_PEERS and pairs < MAX_PORT_PAIRS:
                details[peer] = {}
        ports = details.get(peer)
        if ports is None:
            return
        if port not in ports:
            if pairs == MAX_PORT_PAIRS:
                pairs -= len(ports)
                del details[peer]
                return
            pairs += 1
        ports[port] = ports.get(port, 0) + 1
    try:
        with (proc_net / 'tcp').open(encoding='ascii') as f:
            count = _tcp_table(f, 4, record)
        try:
            f6 = (proc_net / 'tcp6').open(encoding='ascii')
        except FileNotFoundError:
            # Only a genuinely unsupported family is an empty IPv6 table.
            try:
                with socket.socket(socket.AF_INET6, socket.SOCK_STREAM):
                    pass
            except OSError as exc:
                if exc.errno not in (errno.EAFNOSUPPORT, errno.EPROTONOSUPPORT):
                    raise
            else:
                return {}
        else:
            with f6:
                count += _tcp_table(f6, 16, record)
        peers = [{'ip': str(ipaddress.ip_address(peer)), 'count': sum(ports.values()),
                  'ports': [[port, ports[port]] for port in sorted(ports)]}
                 for peer, ports in sorted(details.items(), key=lambda x: (len(x[0]), x[0]))]
        result = {'tcp_established': count, 'tcp_source_ips': len(sources), 'tcp_peers': peers}
        if len(peers) != len(sources):
            result['tcp_peers_truncated'] = True
        return result
    except (OSError, ValueError):
        return {}
# END shared Linux TCP sampler

NODES = '/var/lib/tk-admin/nodes.sqlite'
REPORTS = Path('/run/tk-panel-metrics')
AGG = '/run/tk-panel-aggregate/metrics.json'
NODE_ID = os.environ.get('TK_NODE_ID', 'tk2')
LEGACY = Path('/run/tk-receiver') / (NODE_ID + '.json')
LEGACY_PRIVATE = Path('/run/tk-peers-private') / (NODE_ID + '.json')
SNAPSHOT_MAX = 36 * 1024
ID = re.compile(r'[a-z][a-z0-9-]{0,31}', re.ASCII)
FRESH = 15


def number(x):
    try:
        return type(x) in (float, int) and x >= 0 and math.isfinite(x)
    except OverflowError:
        return False


def ip(x):
    if not isinstance(x, str) or len(x) > 45 or '%' in x:
        return None
    try:
        a = ipaddress.ip_address(x)
        return str(getattr(a, 'ipv4_mapped', None) or a)
    except ValueError:
        return None


@contextmanager
def opendb(path, write=False):
    uri = Path(path).resolve().as_uri() + ('?mode=rw' if write else '?mode=ro')
    with closing(sqlite3.connect(uri, uri=True, isolation_level=None, timeout=.8)) as conn:
        yield conn


def _unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError('duplicate JSON key')
    return obj


def readjson(path, cap=SNAPSHOT_MAX):
    try:
        fd = os.open(path, os.O_NOFOLLOW | os.O_RDONLY | os.O_NONBLOCK)
        with os.fdopen(fd, 'rb') as f:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                return None
            raw = f.read(cap + 1)
        return json.loads(raw, object_pairs_hook=_unique) if len(raw) <= cap else None
    except (ValueError, RecursionError, OSError):
        return None


def publish(path, obj):
    path = Path(path)
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix='.new-', delete=False) as tmp:
        try:
            tmp.write(json.dumps(obj, separators=(',', ':'), allow_nan=False).encode('ascii'))
            tmp.flush()
            os.fchmod(tmp.fileno(), 0o640)
            os.replace(tmp.name, path)
        finally:
            if os.path.exists(tmp.name):
                os.unlink(tmp.name)


# Same contract in the standalone tk2 receiver. Only TCP_COUNTS may be
# copied to scheduling documents, legacy world-readable files or ledgers.
TCP_COUNTS = frozenset(('tcp_established', 'tcp_source_ips'))
TCP_DETAILS = frozenset(('tcp_peers', 'tcp_peers_truncated'))
TCP_FIELDS = TCP_COUNTS | TCP_DETAILS


def tcp_fields_valid(d):
    n, s = d.get('tcp_established'), d.get('tcp_source_ips')
    if (not all(x is None or (type(x) is int and 0 <= x < 2**63) for x in (n, s))
            or (n is not None and s is not None and s > n)):
        return False
    if 'tcp_peers' not in d:
        return 'tcp_peers_truncated' not in d  # old senders, including null counts
    peers, partial = d['tcp_peers'], d.get('tcp_peers_truncated', False)
    if (type(partial) is not bool or type(peers) is not list or n is None or s is None
            or len(peers) > min(s, MAX_PEERS)):
        return False
    seen, total, pairs = set(), 0, 0
    for peer in peers:
        if type(peer) is not dict or peer.keys() != {'ip', 'count', 'ports'}:
            return False
        host, count, ports = peer['ip'], peer['count'], peer['ports']
        if type(host) is not str or len(host) > 39 or '%' in host or host in seen:
            return False
        try:
            addr = ipaddress.ip_address(host)
        except ValueError:
            return False
        if (str(addr) != host or getattr(addr, 'ipv4_mapped', None) is not None
                or addr.is_unspecified or addr.is_loopback):
            return False
        seen.add(host)
        if (type(count) is not int or not 0 < count <= n or type(ports) is not list
                or not ports or len(ports) > MAX_PORT_PAIRS - pairs):
            return False
        pairs += len(ports)
        portset, subtotal = set(), 0
        for pair in ports:
            if type(pair) is not list or len(pair) != 2:
                return False
            port, k = pair
            if (type(port) is not int or not 1 <= port <= 65535 or port in portset
                    or type(k) is not int or not 0 < k <= count):
                return False
            portset.add(port)
            subtotal += k
        if subtotal != count:
            return False
        total += count
    if partial:
        return len(seen) < s and n - total >= s - len(seen)
    return len(seen) == s and total == n


def sample(d, now, received=True):
    fields = {'boot','seq','ts','rx_mbps','tx_mbps'}
    if received:
        fields.add('received')
    if not isinstance(d, dict) or set(d) - TCP_FIELDS != fields or not tcp_fields_valid(d):
        return False
    if type(d['seq']) is not int or not 0 < d['seq'] < 2**63:
        return False
    try:
        if type(d['boot']) is not str or str(uuid.UUID(d['boot'])) != d['boot']:
            return False
    except ValueError:
        return False
    for key in fields - {'boot','seq'}:
        if not number(d[key]):
            return False
    return all(0 <= now-d[k] <= FRESH for k in ('ts','received') if k in fields)
