#!/usr/bin/python3 -B
"""PowerDNS Pipe ABI 1, authoritative only for the configured unsigned child zone."""
import sys
sys.path.insert(0, '/opt/tk-panel/nodes')
from policy import choose

ZONE='tk.example.com'
ZID=1
STATIC={ZONE:[('SOA',60,'ns-tk.example.com. hostmaster.example.com. 2 3600 900 86400 60'),('NS',60,'ns-tk.example.com.')], 'probe.'+ZONE:[('A',60,'192.0.2.10')]}

def reply(parts):
    if len(parts)!=6 or parts[0]!='Q' or parts[2]!='IN': return []
    name=parts[1].lower().rstrip('.'); kind=parts[3]; source=parts[5]; zid=int(parts[4]);
    if zid not in (-1,ZID) or name not in STATIC: return []
    rows=[(t,ttl,data) for t,ttl,data in STATIC[name] if kind in (t,'ANY')]
    if name==ZONE and kind in ('A','ANY') and source not in ('0.0.0.0','::'):
        selected=choose(source)
        if not selected: raise RuntimeError('selection unavailable')
        rows.append(('A',30,selected))
    return ['DATA\t%s\tIN\t%s\t%d\t%d\t%s'%(parts[1],t,ttl,ZID,data) for t,ttl,data in rows]

if sys.stdin.readline().rstrip()!='HELO\t1': sys.exit(1)
print('OK\ttk-select',flush=True)
for line in sys.stdin:
    try:
        for row in reply(line.rstrip('\n').split('\t')): print(row)
        print('END',flush=True)
    except Exception:
        print('FAIL',flush=True)
