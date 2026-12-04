#!/usr/bin/env python3
"""Panel-side aggregator for active-binding counts reported by resolvers.

Resolvers know how many clients each exit has (their local bindings table).
This service merges those reports into one global view that every resolver
reads, so "no active clients" means the same thing on every resolver.

Listens on loopback only; put it behind the same TLS gateway as the panel.
"""
import ipaddress
import json
import os
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'node'))
import bindings  # noqa: E402

STORE = Path(os.environ.get('TK_BINDINGS_STORE', '/run/tk-bindings/counts.json'))
TOKEN_FILE = Path(os.environ.get('TK_BINDINGS_TOKEN', '/etc/tk-bindings/token'))
ADDR = (os.environ.get('TK_BINDINGS_HOST', '127.0.0.1'),
        int(os.environ.get('TK_BINDINGS_PORT', '18114')))
MAX_BODY = 16 * 1024


def token():
    try:
        value = TOKEN_FILE.read_text(encoding='utf-8').strip()
    except OSError:
        return ''
    return value if len(value) >= 32 else ''


def valid(payload):
    hosts = payload.get('hosts') if isinstance(payload, dict) else None
    if not isinstance(hosts, dict) or len(hosts) > 256:
        return None
    out = {}
    for host, n in hosts.items():
        try:
            ipaddress.ip_address(host)
        except ValueError:
            return None
        if not isinstance(n, int) or isinstance(n, bool) or not 0 <= n <= 1_000_000:
            return None
        out[host] = n
    return out


class Handler(BaseHTTPRequestHandler):
    server_version = 'tk-bindings'
    sys_version = ''

    def log_message(self, *args):
        pass

    def send_json(self, code, obj):
        raw = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        if self.path != '/bindings':
            return self.send_json(404, {'error': 'not found'})
        if self.headers.get('X-Bindings-Token', '') != token():
            return self.send_json(403, {'error': 'forbidden'})
        return self.send_json(200, bindings.load(str(STORE)))

    def do_POST(self):
        if self.path != '/bindings':
            return self.send_json(404, {'error': 'not found'})
        if self.headers.get('X-Bindings-Token', '') != token():
            return self.send_json(403, {'error': 'forbidden'})
        try:
            length = int(self.headers.get('Content-Length') or 0)
        except ValueError:
            return self.send_json(400, {'error': 'bad length'})
        if not 0 < length <= MAX_BODY:
            return self.send_json(400, {'error': 'bad length'})
        try:
            payload = json.loads(self.rfile.read(length).decode('utf-8'))
        except (UnicodeDecodeError, ValueError):
            return self.send_json(400, {'error': 'bad json'})
        counts = valid(payload)
        if counts is None:
            return self.send_json(400, {'error': 'bad payload'})
        store = bindings.merge(bindings.load(str(STORE)), counts)
        bindings.save(str(STORE), store)
        return self.send_json(200, {'ok': True, 'hosts': len(counts)})


def main():
    if not token():
        raise SystemExit('missing token file: %s' % TOKEN_FILE)
    STORE.parent.mkdir(parents=True, exist_ok=True)
    with ThreadingHTTPServer(ADDR, Handler) as server:
        server.serve_forever()


if __name__ == '__main__':
    main()
