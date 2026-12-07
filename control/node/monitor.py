#!/usr/bin/python3 -B
"""Local bandwidth + DNS latency watchdog.

Reads /etc/tk-monitor.json, samples the NIC every `step` seconds and asks the
zone's authoritative server for an A record. Emits one JSON line to stdout
(journald) when a threshold state changes, never on every sample.
"""
import json
import os
import random
import socket
import struct
import sys
import time

CONF = os.environ.get('TK_MONITOR_CONF', '/etc/tk-monitor.json')
BW_HIGH = 0.80
BW_CRIT = 0.95
DNS_SLOW = 0.300
DNS_TIMEOUT = 2.0


def load_conf():
    with open(CONF, encoding='utf-8') as f:
        c = json.load(f)
    for k in ('id', 'iface', 'capacity', 'dns', 'zone'):
        if k not in c:
            raise SystemExit('missing %s in %s' % (k, CONF))
    c['capacity'] = float(c['capacity'])
    c['step'] = float(c.get('step', 30))
    return c


def counters(iface):
    base = '/sys/class/net/%s/statistics/' % iface
    with open(base + 'rx_bytes') as f:
        rx = int(f.read())
    with open(base + 'tx_bytes') as f:
        tx = int(f.read())
    return rx, tx


def dns_rtt(server, zone, timeout=DNS_TIMEOUT):
    tid = random.randrange(0, 65536)
    q = struct.pack('!HHHHHH', tid, 0x0100, 1, 0, 0, 0)
    for label in zone.rstrip('.').split('.'):
        q += bytes([len(label)]) + label.encode('ascii')
    q += b'\x00' + struct.pack('!HH', 1, 1)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    t0 = time.monotonic()
    try:
        s.sendto(q, (server, 53))
        data, _ = s.recvfrom(512)
        if len(data) < 12 or data[:2] != q[:2]:
            return None
        return time.monotonic() - t0
    except OSError:
        return None
    finally:
        s.close()


def emit(event, **kw):
    doc = {'event': event, 'ts': round(time.time(), 3)}
    doc.update(kw)
    print(json.dumps(doc, separators=(',', ':'), ensure_ascii=False), flush=True)


def main():
    c = load_conf()
    iface, cap, server, zone = c['iface'], c['capacity'], c['dns'], c['zone']
    emit('start', id=c['id'], iface=iface, capacity=cap, dns=server, zone=zone)
    prev = counters(iface)
    then = time.monotonic()
    bw_state = None
    dns_state = None
    highs = 0
    while True:
        time.sleep(max(0.0, c['step'] - (time.monotonic() - then)))
        cur = counters(iface)
        now = time.monotonic()
        dt = max(1e-6, now - then)
        mbps = (cur[0] - prev[0] + cur[1] - prev[1]) * 8.0 / dt / 1e6
        prev, then = cur, now
        util = mbps / cap if cap > 0 else 0.0
        highs = highs + 1 if util >= BW_HIGH else 0
        level = 'crit' if util >= BW_CRIT else ('high' if highs >= 3 else None)
        if level != bw_state:
            if level:
                emit('bw_' + level, id=c['id'], util=round(util, 3),
                     mbps=round(mbps, 2), capacity=cap)
            else:
                emit('bw_ok', id=c['id'], util=round(util, 3), mbps=round(mbps, 2))
            bw_state = level
        rtt = dns_rtt(server, zone)
        if rtt is None:
            new = 'down'
        elif rtt > DNS_SLOW:
            new = 'slow'
        else:
            new = None
        if new != dns_state:
            if new:
                emit('dns_' + new, id=c['id'], server=server, zone=zone,
                     rtt_ms=None if rtt is None else round(rtt * 1000))
            else:
                emit('dns_ok', id=c['id'], server=server, rtt_ms=round(rtt * 1000))
            dns_state = new


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError) as exc:
        print('monitor failed: %s' % exc, file=sys.stderr, flush=True)
        raise
