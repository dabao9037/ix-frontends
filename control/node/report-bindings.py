#!/usr/bin/env python3
"""Report this resolver's active-binding counts per exit to the panel.

Run every 5 seconds from a timer. With no panel URL configured the counts are
written straight to the local snapshot path, which is what a single-machine
install needs.
"""
import json
import os
import sys
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import bindings  # noqa: E402

DB = os.environ.get('TK_BIND_DB', '/var/lib/tk-select/bind.sqlite')
STORE = Path(os.environ.get('TK_BINDINGS_STORE', '/run/tk-bindings/counts.json'))
PANEL = os.environ.get('TK_PANEL_URL', '').rstrip('/')
TOKEN_FILE = Path(os.environ.get('TK_BINDINGS_TOKEN', '/etc/tk-bindings/token'))


def token():
    try:
        return TOKEN_FILE.read_text(encoding='utf-8').strip()
    except OSError:
        return ''


def post(counts):
    body = json.dumps({'hosts': counts}).encode()
    req = urllib.request.Request(PANEL + '/bindings', data=body, method='POST')
    req.add_header('Content-Type', 'application/json')
    req.add_header('X-Bindings-Token', token())
    with urllib.request.urlopen(req, timeout=5) as resp:
        if resp.status != 200:
            raise RuntimeError('panel returned %s' % resp.status)


def main():
    counts = bindings.count_active(DB)
    if not counts:
        return 0
    if PANEL:
        post(counts)
    else:
        bindings.save(str(STORE), bindings.merge(bindings.load(str(STORE)), counts))
    return 0


if __name__ == '__main__':
    sys.exit(main())
