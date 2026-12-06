"""Compatible DNS selector. Caller supplies actual peer IP, never raw ECS/XFF."""
from contextlib import closing
import hashlib
import os
import math
import sqlite3
import time
from common import AGG, FRESH, NODES, REPORTS, ip, number, opendb, readjson
import bindings

TTL=18000; MAX_ROWS=65536; DB='/var/lib/tk-select/bind.sqlite'
# A node that misses one 5s report is unusable; 2s covers scheduling jitter.
LIVE=15

def decide(source,row,nodes,doc,now,counts=None,live=None):
    # The legacy table stores IPs, not node IDs. Don't inherit another node's
    # clients when an address is reused by a node registered later.
    existing=row if (row and row[0] in nodes and number(row[1]) and row[1]>=nodes[row[0]][3]) else (None,None)
    old,stamp=existing; cur=nodes.get(old); entries={}
    if isinstance(doc,dict) and number(doc.get('sampled')) and 0<=now-doc['sampled']<=FRESH and isinstance(doc.get('nodes'),dict):
        for host,(nid,state,cap,created,w) in nodes.items():
            d=doc['nodes'].get(nid)
            if (isinstance(d,dict) and d.get('ip')==host and d.get('capacity')==cap and number(d.get('load'))
                    and all(number(d.get(k)) and 0<=now-d[k]<=FRESH for k in ('ts','received'))
                    and (live is None or live.get(nid,False))):
                clients=d.get('tcp_client_ips')
                if not isinstance(clients,int):
                    clients=d.get('tcp_source_ips')
                if not isinstance(clients,int):
                    clients=None
                entries[host]=(d['load']/cap, d.get('high'),d.get('low'),clients,d['load'])
    available=[h for h in entries if nodes[h][1]=='active']
    def best(hosts):
        low=min(entries[h][4] for h in hosts); tied=sorted(h for h in hosts if entries[h][4]==low)
        near=[h for h in tied if entries[h][4]<=low*1.10+1e-12]
        top=max(nodes[h][4] for h in near); near=[h for h in near if nodes[h][4]==top]
        return old if old in near else near[int.from_bytes(hashlib.sha256(source.encode()).digest()[:8],'big')%len(near)]
    if cur and now < stamp+TTL:
        item=entries.get(old)
        # One missed report revokes the lease: never hand back a silent node.
        if item is None:
            if available: return best(available),True
            return None,False
        # Drain never receives new clients, but existing leases survive to expiry.
        if (cur[1]=='active' and stamp<=now and item and item[0]>=.8 and type(item[1]) is int and item[1]>=3
                and type(item[3]) is int and item[3]>=2):
            spare=[h for h in available if h!=old and entries[h][0]<=.2 and type(entries[h][2]) is int and entries[h][2]>=3]
            if spare: return best(spare),True
        return old,False
    if available:
        clients={h:entries[h][3] for h in available}
        if all(isinstance(v,int) for v in clients.values()):
            h=bindings.rank_by_clients(available,{x:entries[x][0] for x in available},clients,source,hashlib.sha256,
                weights={h:nodes[h][4] for h in available},loads={h:entries[h][4] for h in available})
        else:
            h=best(available)
        return h,True
    return None,False

def choose(source,now=None,dbpath=DB,metpath=AGG,*,nodespath=NODES,bindpath='/run/tk-bindings/counts.json',reportpath=REPORTS):
    source=ip(source)
    if not source or (now is not None and not number(now)): return None
    try:
        with opendb(nodespath) as registry, closing(sqlite3.connect(dbpath,timeout=.4,isolation_level=None)) as db:
            def select():
                stamp=time.time() if now is None else now
                # Always consult live revocation state, including when metrics are stale or absent.
                nodes={h:(n,s,c,created,w) for n,h,c,s,token,created,w in registry.execute("SELECT id,ip,capacity,state,token_hash,created,weight FROM nodes WHERE state IN ('active','draining')") if h and ip(h)==h and number(c) and c>0 and number(created) and isinstance(token,str) and len(token)==64}
                reg=db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='bindings'").fetchone()
                row=db.execute('SELECT host,assigned FROM bindings WHERE source=?',(source,)).fetchone() if reg else None
                counts=bindings.fresh(bindings.load(bindpath), stamp)
                live=None
                if reportpath is not None:
                    live={}
                    for _h,(_n,_s,_c,_cr,_w) in nodes.items():
                        try: live[_n]=0<=stamp-os.stat(os.path.join(reportpath,_n+'.json')).st_mtime<=LIVE
                        except OSError: live[_n]=False
                h,w=decide(source,row,nodes,readjson(metpath,4<<20),stamp,counts,live); return h,w,stamp,row,reg
            h,w,_,_,_=select()
            if not w: return h
            db.execute('BEGIN IMMEDIATE')
            h,w,stamp,row,reg=select()
            if not w: return h
            if not reg: db.execute('CREATE TABLE bindings(source TEXT PRIMARY KEY,host TEXT NOT NULL,assigned REAL NOT NULL) WITHOUT ROWID')
            if row is None and db.execute('SELECT count(*) FROM bindings').fetchone()[0]>=MAX_ROWS:
                evicted=db.execute('DELETE FROM bindings WHERE source=(SELECT source FROM bindings WHERE assigned<=? ORDER BY assigned LIMIT 1)',(stamp-TTL,))
                if not evicted.rowcount: return None
            db.execute('INSERT INTO bindings(source,host,assigned) VALUES(?,?,?) ON CONFLICT(source) DO UPDATE SET host=excluded.host,assigned=excluded.assigned',(source,h,stamp))
            db.commit(); return h
    except (sqlite3.Error,OSError,OverflowError): return None
