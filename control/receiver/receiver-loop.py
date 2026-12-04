#!/usr/bin/env python3
"""Single-node HTTPS metrics receiver. Run as a dedicated non-root Linux user.

Needs permission to bind 443 (e.g. CAP_NET_BIND_SERVICE), read its private
key/token, and own /run/tk-receiver (0755, not writable by other users).
Token: one random Bearer credential (32-256 token characters). Pinning is
performed by the sender; the server does not authenticate clients by cert.
Keep the private SQLite replay ledger across service restarts. Clearing /run
(e.g. host reboot) also clears replay history. At 8192 distinct boots further
new boot IDs are refused, rather than silently permitting retired IDs again.
"""
import concurrent.futures
import ipaddress
import hmac
import json
import math
import os
from pathlib import Path
import re
import socket
import sqlite3
import ssl
import stat
import tempfile
import threading
import time
import uuid

ADDR = ('127.0.0.1', 18113)
ETC = Path('/etc/tk-receiver')
RUN = Path('/run/tk-receiver')
NODE_ID = os.environ.get('TK_NODE_ID', 'tk2')  # one receiver per node id
ENDPOINT = ('/v1/nodes/%s/metrics' % NODE_ID).encode()
PRIVATE = Path('/run/tk-peers-private') / (NODE_ID + '.json')
MAX_HEADER, MAX_BODY, MAX_BOOTS = 8192, 32 * 1024, 8192
MAX_PEERS, MAX_PORT_PAIRS = 128, 512
MAX_AGE, AHEAD = 60, 10
WORKERS, DEADLINE = 8, 8
FIELDS = {'boot', 'seq', 'ts', 'rx_mbps', 'tx_mbps'}


class Reject(Exception):
    def __init__(self, status=400):
        self.status = status


def unique(pairs):
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise Reject()
    return obj


# Same contract in the standalone tk2 receiver. Only TCP_COUNTS may be
# copied to scheduling documents, legacy world-readable files or ledgers.
TCP_COUNTS = frozenset(('tcp_established', 'tcp_source_ips', 'tcp_client_ips'))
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


def metrics(body):
    try:
        d = json.loads(body.decode('utf-8'), object_pairs_hook=unique)
        if type(d) is not dict or set(d) - TCP_FIELDS != FIELDS or not tcp_fields_valid(d):
            raise Reject()
        if type(d['boot']) is not str:
            raise Reject()
        boot = str(uuid.UUID(d['boot']))
        if boot != d['boot'].lower():
            raise Reject()
        d['boot'] = boot
        if type(d['seq']) is not int or not 0 < d['seq'] < 2**63:
            raise Reject()
        for k in ('ts', 'rx_mbps', 'tx_mbps'):
            value = d[k]
            if type(value) not in (int, float) or not math.isfinite(value) or value < 0:
                raise Reject()
            d[k] = float(value)
        return d
    except (ValueError, OverflowError, RecursionError) as exc:
        raise Reject() from exc


def publish(path, data, mode):
    # No truncation of the existing inode; readers see the whole old or new row.
    with tempfile.NamedTemporaryFile(dir=path.parent, prefix='.publish-', delete=False) as f:
        tmp = Path(f.name)
        try:
            f.write(data.encode('ascii') + b'\n')
            f.flush()
            os.fchmod(f.fileno(), mode)
            os.fsync(f.fileno())
            os.replace(tmp, path)
        finally:
            tmp.unlink(missing_ok=True)


def summary(snap):
    allowed = FIELDS | TCP_COUNTS | {'received'}
    return json.dumps({k: v for k, v in snap.items() if k in allowed},
                      allow_nan=False, separators=(',', ':'))


class Store:
    def __init__(self, directory, clock=time.time, private=PRIVATE):
        self.private = private
        self.clock = clock
        self.lock = threading.Lock()
        self.path = directory / (NODE_ID + '.json')
        dbpath = directory / '.replay.sqlite3'
        self.db = sqlite3.connect(dbpath, check_same_thread=False)
        try:
            with self.db:
                self.db.execute('CREATE TABLE IF NOT EXISTS boots (id TEXT PRIMARY KEY)')
                self.db.execute('CREATE TABLE IF NOT EXISTS latest (id INTEGER PRIMARY KEY CHECK(id=1), data TEXT NOT NULL)')
            row = self.db.execute('SELECT data FROM latest WHERE id=1').fetchone()
            if row:
                # Replay recovery republishes only the scalar summary. A private
                # file from another generation must never be joined to it.
                publish(self.path, summary(json.loads(row[0])), 0o644)
            elif self.path.exists():
                raise RuntimeError('missing replay history for existing snapshot')
        except BaseException:
            self.db.close()
            raise

    def accept(self, d):
        with self.lock, self.db:
            now = self.clock()
            if not now - MAX_AGE <= d['ts'] <= now + AHEAD:
                raise Reject(422)
            row = self.db.execute('SELECT data FROM latest WHERE id=1').fetchone()
            last = json.loads(row[0]) if row else None
            switch = not last or d['boot'] != last['boot']
            if last and (d['ts'] < last['ts'] or
                         (not switch and d['seq'] <= last['seq']) or
                         (switch and d['ts'] == last['ts'])):
                raise Reject(409)
            if switch:
                if self.db.execute('SELECT 1 FROM boots WHERE id=?', (d['boot'],)).fetchone():
                    raise Reject(409)
                if self.db.execute('SELECT count(*) FROM boots').fetchone()[0] >= MAX_BOOTS:
                    raise Reject(503)
                self.db.execute('INSERT INTO boots VALUES (?)', (d['boot'],))
            snap = dict(d, received=now)
            data = summary(snap)  # strip before any SQLite bind / journal write
            self.db.execute('INSERT OR REPLACE INTO latest VALUES (1,?)', (data,))
            # Replay safety precedes visibility; failed publication returns 503.
            self.db.commit()
            publish(self.path, data, 0o644)
            if 'tcp_peers' in snap:
                # Dedicated setgid directory; do not fall back to public RUN.
                publish(self.private, json.dumps(snap, allow_nan=False, separators=(',', ':')), 0o640)
            else:
                self.private.unlink(missing_ok=True)


def read_token(path):
    with path.open('rb') as f:
        token = f.read(259).removesuffix(b'\n').removesuffix(b'\r')
    if not re.fullmatch(rb'[A-Za-z0-9._~+/\-]{32,256}={0,2}', token) or len(token) > 256:
        raise ValueError('invalid token file')
    return token


def parse_header(buf, token):
    first, *lines = buf.split(b'\r\n')
    if first != b'POST ' + ENDPOINT + b' HTTP/1.1':
        raise Reject(404)
    if len(lines) > 48:
        raise Reject(431)
    headers = {}
    for line in lines:
        key, sep, value = line.partition(b':')
        key = key.lower()
        if (not sep or not re.fullmatch(rb"[!#$%&'*+.^_`|~0-9a-z-]+", key)
                or key in headers or not re.fullmatch(rb'[\t\x20-\x7e]*', value)):
            raise Reject()
        headers[key] = value.strip(b' \t')
    if not headers.get(b'host') or {b'transfer-encoding', b'content-encoding', b'expect'} & headers.keys():
        raise Reject()
    scheme, _, presented = headers.get(b'authorization', b'').partition(b' ')
    if scheme.lower() != b'bearer' or not hmac.compare_digest(presented, token):
        raise Reject(401)
    if not re.fullmatch(rb'application/json(?:\s*;\s*charset=utf-8)?', headers.get(b'content-type', b'').lower()):
        raise Reject(415)
    length = headers.get(b'content-length', b'')
    if not re.fullmatch(rb'[0-9]{1,8}', length):
        raise Reject()
    if not 0 < int(length) <= MAX_BODY:
        raise Reject(413)
    return int(length)


def remaining(end):
    delay = end - time.monotonic()
    if delay <= 0:
        raise TimeoutError
    return delay


def read_request(sock, end, token):
    def recv(n):
        sock.settimeout(remaining(end))
        chunk = sock.recv(n)
        if not chunk:
            raise Reject()
        return chunk

    buf = bytearray()
    while b'\r\n\r\n' not in buf:
        if len(buf) >= MAX_HEADER:
            raise Reject(431)
        buf.extend(recv(min(1024, MAX_HEADER - len(buf))))
    head, body = buf.split(b'\r\n\r\n', 1)
    size = parse_header(bytes(head), token)
    if len(body) > size:
        raise Reject()
    while len(body) < size:
        body.extend(recv(size - len(body)))
    return metrics(body)


REASONS = {204:'No Content', 400:'Bad Request', 401:'Unauthorized', 404:'Not Found',
           409:'Conflict', 413:'Content Too Large', 415:'Unsupported Media Type',
           422:'Unprocessable Content', 431:'Headers Too Large', 503:'Service Unavailable'}


def connection(raw, ctx, store, token):
    end = time.monotonic() + DEADLINE
    with raw:
        try:
            raw.settimeout(remaining(end))
            with ctx.wrap_socket(raw, server_side=True) as tls:
                try:
                    store.accept(read_request(tls, end, token))
                    status = 204
                except Reject as exc:
                    status = exc.status
                except (OSError, sqlite3.Error):
                    status = 503
                tls.settimeout(remaining(end))
                headers = '' if status == 204 else 'Content-Length: 0\r\n'
                if status == 401:
                    headers += 'WWW-Authenticate: Bearer\r\n'
                tls.sendall(f'HTTP/1.1 {status} {REASONS[status]}\r\n{headers}Connection: close\r\n\r\n'.encode('ascii'))
        except OSError:
            pass  # never log headers, tokens, request bodies, or TLS errors


def tls_context():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.options |= ssl.OP_NO_RENEGOTIATION
    ctx.load_cert_chain(ETC / 'server.crt', ETC / 'server.key')
    return ctx


def main():
    if os.geteuid() == 0:
        raise SystemExit('refusing to run as root')
    os.umask(0o077)
    mode = RUN.lstat()
    if (not stat.S_ISDIR(mode.st_mode) or mode.st_uid != os.geteuid()
            or mode.st_mode & 0o022 or not mode.st_mode & stat.S_IXOTH):
        raise SystemExit('need service-owned searchable runtime directory')
    token, ctx = read_token(ETC / (NODE_ID + '.token')), tls_context()
    with socket.create_server(ADDR, backlog=32) as server:
        store = Store(RUN)
        # No queued user-space handshakes or sockets; backpressure before accept.
        slots = threading.BoundedSemaphore(WORKERS)
        with concurrent.futures.ThreadPoolExecutor(WORKERS) as pool:
            while True:
                slots.acquire()
                raw, _ = server.accept()
                pool.submit(connection, raw, ctx, store, token).add_done_callback(lambda _: slots.release())


if __name__ == '__main__':
    main()
