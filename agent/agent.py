"""TK2 outbound-only NIC reporter. Run with Python 3; no third-party modules."""
import http.client
import json
import math
import re
import ssl
import sys
import time
import uuid
from pathlib import Path

import ipaddress
import errno
import socket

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
    clients = set()
    def record(peer, port):
        nonlocal pairs
        if port >= 1000:
            clients.add(peer)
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
        result = {'tcp_established': count, 'tcp_source_ips': len(sources),
                  'tcp_client_ips': len(clients), 'tcp_peers': peers}
        if len(peers) != len(sources):
            result['tcp_peers_truncated'] = True
        return result
    except (OSError, ValueError):
        return {}
# END shared Linux TCP sampler

def wire_json(data):
    def encode(obj):
        return json.dumps(obj, allow_nan=False, separators=(',', ':')).encode('ascii')
    raw = encode(data)
    if len(raw) > METRICS_MAX_BODY and 'tcp_peers' in data:
        # Defensive fallback should budgets or encoders change in the future.
        small = dict(data, tcp_peers=[])
        small['tcp_peers_truncated'] = data['tcp_source_ips'] > 0
        raw = encode(small)
    return raw


HOST = '203.0.113.10'
ROUTE = '/v1/nodes/tk2/metrics'
CERT = '/etc/tk-agent/server.crt'
TOKEN = Path('/etc/tk-agent/tk2.token')
NIC = Path('/sys/class/net/ens3/statistics')
PERIOD = 5.0


def counters():
    try:
        pair = tuple(int((NIC / name).read_text()) for name in ('rx_bytes', 'tx_bytes'))
        return pair if min(pair) >= 0 else None
    except (OSError, ValueError):
        return None


def rates(before, after, elapsed):
    # A delayed or reset window is a missing sequence, not a fresh 5s reading.
    if before is None or after is None or not 3 <= elapsed <= 7:
        return None
    deltas = [y-x for x, y in zip(before, after)]
    return tuple(d*8/(elapsed*1_000_000) for d in deltas) if min(deltas) >= 0 else None


def post(payload, context, token):
    # HTTPSConnection goes directly to this numeric host: it doesn't consult
    # proxy variables or follow HTTP redirects. Host checking includes IP SAN.
    conn = http.client.HTTPSConnection(HOST, 6543, timeout=3, context=context)
    try:
        conn.request('POST', ROUTE, wire_json(payload),
                     {'Authorization': 'Bearer ' + token, 'Content-Type': 'application/json'})
        response = conn.getresponse()
        if response.status in (400, 413, 422) and 'tcp_peers' in payload:
            # A pre-upgrade receiver rejects extra fields; an old proxy may
            # still enforce 2 KiB. Retry only once, preserving the generation.
            conn.close()
            return post({k:v for k,v in payload.items() if k not in
                         ('tcp_peers','tcp_peers_truncated')}, context, token)
        if not 200 <= response.status < 300:
            raise ValueError('non-success HTTP status: %d' % response.status)
    finally:
        conn.close()


def run():
    ctx = ssl.create_default_context()  # public IP SAN through gateway; also trust original cert below for rollback
    ctx.load_verify_locations(cafile=CERT)
    token = TOKEN.read_text(encoding='ascii').strip()
    if not re.fullmatch(r'[A-Za-z0-9._~+/-]+=*', token):
        raise ValueError('invalid bearer token file')
    boot = str(uuid.uuid4())
    previous, then = counters(), time.monotonic()
    due, seq = then + PERIOD, 0
    while True:
        time.sleep(max(0.0, due-time.monotonic()))
        current, now = counters(), time.monotonic()
        slots = 1 + math.floor(max(0.0, now-due)/PERIOD)
        due += PERIOD*slots
        seq += slots
        pair = rates(previous, current, now-then)
        previous, then = current, now
        if pair is None:
            continue
        payload = dict(boot=boot, seq=seq, ts=time.time(), rx_mbps=pair[0], tx_mbps=pair[1])
        payload.update(tcp_counts())
        try:
            post(payload, ctx, token)
        except (OSError, http.client.HTTPException, ValueError) as exc:
            # No token, payload, server-supplied reason or body in logs.
            print('metrics POST failed:', type(exc).__name__, file=sys.stderr, flush=True)


if __name__ == '__main__':
    run()
