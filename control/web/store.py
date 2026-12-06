"""Local registry and private administrator credentials. No network operations."""
import contextlib
import hashlib
import hmac
import ipaddress
import json
import math
import os
import re
import secrets
import sqlite3
import stat
import time
from pathlib import Path

ROOT = Path('/var/lib/tk-admin')
METRICS = Path('/run/tk-panel-metrics')
ID = re.compile(r'[a-z][a-z0-9-]{0,31}\Z')
TTL = 15
MAX_METRIC_BYTES = 128 * 1024
KDF = 600_000
DDL = '''CREATE TABLE nodes(id TEXT PRIMARY KEY, name TEXT NOT NULL, ip TEXT UNIQUE, capacity REAL NOT NULL CHECK(capacity>0), weight INTEGER NOT NULL DEFAULT 1, state TEXT NOT NULL CHECK(state IN ('pending','active','draining','deleted')), token_hash TEXT, enroll_hash TEXT, enroll_until REAL, created REAL NOT NULL)'''
class Problem(Exception):
    def __init__(self, message, status=400):
        super().__init__(message)
        self.status = status


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def derive(password, salt):
    return hashlib.pbkdf2_hmac('sha256', password.encode(), salt, KDF)


@contextlib.contextmanager
def connection(path, init=False):
    if path.is_symlink() or (not init and not path.is_file()):
        raise RuntimeError('数据库未初始化或路径不安全')
    con = sqlite3.connect(path.as_uri() + ('?mode=rwc' if init else '?mode=rw'), uri=True, timeout=4, isolation_level=None)
    con.row_factory = sqlite3.Row
    try:
        yield con
    finally:
        con.close()


def migrate_nodes(root):
    """Additive schema upgrade for existing installs (weight column)."""
    path = root / 'nodes.sqlite'
    with connection(path) as n:
        n.execute('BEGIN IMMEDIATE')
        if 'weight' not in {r[1] for r in n.execute('PRAGMA table_info(nodes)')}:
            n.execute('ALTER TABLE nodes ADD COLUMN weight INTEGER NOT NULL DEFAULT 1')
        n.commit()


def initialize(root, password):
    if not 20 <= len(password.encode()) <= 256 or any(not c.isprintable() for c in password):
        raise Problem('管理员密码须为 20–256 字节的可打印字符。')
    if not root.exists():
        root.mkdir(mode=0o750, parents=True, exist_ok=False)
        root.chmod(0o750)
    if root.is_symlink() or root.stat().st_mode & 0o022:
        raise RuntimeError('数据库目录不得是符号链接、组可写或公共可写')
    auth = root / 'admin-auth.sqlite'
    fd = os.open(auth, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    os.close(fd)
    try:
        nodefile=root/'nodes.sqlite'
        if not nodefile.exists():
            nodefd=os.open(nodefile,os.O_EXCL|os.O_CREAT|os.O_WRONLY|os.O_NOFOLLOW,0o640)
            try: os.fchmod(nodefd,0o640)
            finally: os.close(nodefd)
        with connection(nodefile, True) as n:
            n.execute('BEGIN IMMEDIATE')
            if not n.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='nodes'").fetchone():
                n.execute(DDL)
            n.execute('SELECT id,name,ip,capacity,state,token_hash,enroll_hash,enroll_until,created FROM nodes LIMIT 0')
            if 'weight' not in {r[1] for r in n.execute('PRAGMA table_info(nodes)')}:
                n.execute('ALTER TABLE nodes ADD COLUMN weight INTEGER NOT NULL DEFAULT 1')
            n.commit()
        with connection(auth) as a:
            a.execute('BEGIN IMMEDIATE')
            a.execute('CREATE TABLE admin (id INTEGER PRIMARY KEY CHECK(id=1), salt BLOB NOT NULL, verifier BLOB NOT NULL)')
            a.execute('CREATE TABLE attempts (ts REAL NOT NULL)')
            a.execute('CREATE TABLE sessions (sid TEXT PRIMARY KEY, csrf TEXT NOT NULL, created REAL NOT NULL, seen REAL NOT NULL)')
            salt = secrets.token_bytes(24)
            a.execute('INSERT INTO admin VALUES(1,?,?)',(salt,derive(password,salt)))
            a.commit()
    except BaseException:
        # Only the private auth file created exclusively above belongs to this failed init.
        auth.unlink()
        raise


LOCK_MESSAGE='此 IP 已因连续 5 次登录失败被锁定，请联系管理员解封。'

def canonical_peer(peer):
    try:
        if not isinstance(peer,str) or '%' in peer: raise ValueError
        addr=ipaddress.ip_address(peer)
        return str(getattr(addr,'ipv4_mapped',None) or addr)
    except ValueError: raise Problem('无法确认请求的来源地址。',403) from None

def migrate_auth(root):
    with connection(root/'admin-auth.sqlite') as a:
        a.execute('BEGIN IMMEDIATE')
        a.execute('CREATE TABLE IF NOT EXISTS auth_migrations (name TEXT PRIMARY KEY)')
        a.execute('CREATE TABLE IF NOT EXISTS ip_login (peer TEXT PRIMARY KEY, failures INTEGER NOT NULL CHECK(failures BETWEEN 1 AND 5), locked_at REAL)')
        a.execute('CREATE TRIGGER IF NOT EXISTS revoke_after_password AFTER UPDATE OF salt,verifier ON admin BEGIN DELETE FROM sessions; END')
        if a.execute("INSERT OR IGNORE INTO auth_migrations VALUES ('ip-lock-v1')").rowcount:
            a.execute('DELETE FROM sessions')
            a.execute('DELETE FROM attempts')
        a.commit()

def is_locked(root,peer):
    with connection(root/'admin-auth.sqlite') as a:
        return a.execute('SELECT 1 FROM ip_login WHERE peer=? AND locked_at IS NOT NULL',(canonical_peer(peer),)).fetchone() is not None

def change_password(root,password):
    if not 20<=len(password.encode())<=256 or not password.isprintable(): raise Problem('密码须为 20–256 字节可打印字符。')
    salt=secrets.token_bytes(24); verifier=derive(password,salt)
    with connection(root/'admin-auth.sqlite') as a:
        a.execute('BEGIN IMMEDIATE'); a.execute('UPDATE admin SET salt=?,verifier=? WHERE id=1',(salt,verifier)); a.execute('DELETE FROM sessions'); a.commit()

def secure_login(root, username, password, peer):
    peer=canonical_peer(peer)
    with connection(root/'admin-auth.sqlite') as a:
        # Compute expensive KDF outside the writer lock. Recheck password version,
        # lock status and consecutive failure count in the same serialized transaction.
        row=a.execute('SELECT salt,verifier FROM admin WHERE id=1').fetchone()
        valid=hmac.compare_digest(derive(password,row['salt']),row['verifier']) and username=='admin'
        a.execute('BEGIN IMMEDIATE'); now=time.time()
        state=a.execute('SELECT failures,locked_at FROM ip_login WHERE peer=?',(peer,)).fetchone()
        if state and state['locked_at'] is not None: raise Problem(LOCK_MESSAGE,423)
        if not a.execute('SELECT 1 FROM admin WHERE id=1 AND verifier=?',(row['verifier'],)).fetchone(): raise Problem('登录信息已更新，请重试。',409)
        if not valid:
            failures=1+(state['failures'] if state else 0)
            a.execute('INSERT OR REPLACE INTO ip_login VALUES(?,?,?)',(peer,failures,now if failures>=5 else None)); a.commit()
            if failures>=5: raise Problem(LOCK_MESSAGE,423)
            raise Problem('用户名或密码不正确。',403)
        a.execute('DELETE FROM ip_login WHERE peer=?',(peer,))
        sid=secrets.token_urlsafe(32); csrf=secrets.token_urlsafe(32)
        a.execute('DELETE FROM sessions WHERE created<? OR seen<?',(now-8*3600,now-1800))
        a.execute('DELETE FROM sessions WHERE sid IN (SELECT sid FROM sessions ORDER BY created DESC LIMIT -1 OFFSET 15)')
        a.execute('DELETE FROM attempts')
        a.execute('INSERT INTO sessions VALUES(?,?,?,?)',(digest(sid),csrf,now,now)); a.commit()
    return sid


def session(root,sid,*,touch=True):
    if not re.fullmatch('[A-Za-z0-9_-]{43}',sid): return None
    with connection(root/'admin-auth.sqlite') as a:
        now=time.time(); key=digest(sid)
        if touch: a.execute('BEGIN IMMEDIATE')
        row=a.execute('SELECT csrf FROM sessions WHERE sid=? AND seen>? AND created>?',(key,now-1800,now-8*3600)).fetchone()
        if touch:
            if row: a.execute('UPDATE sessions SET seen=? WHERE sid=?',(now,key))
            a.commit()
        return row['csrf'] if row else None


def last_metric(mdir, nid, now=None):
    """Display snapshot; may be stale. Never use directly to authorize an action."""
    if not ID.fullmatch(nid): return None
    now=time.time() if now is None else now
    try:
        fd=os.open(mdir/(nid+'.json'), os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd,'rb') as f:
            if not stat.S_ISREG(os.fstat(fd).st_mode): return None
            raw=f.read(MAX_METRIC_BYTES + 1)
        if len(raw)>MAX_METRIC_BYTES: return None
        m=json.loads(raw)
        for key in ('received','rx_mbps','tx_mbps', *(('ts',) if 'ts' in m else ())):
            v=m[key]
            if type(v) not in (float,int) or not math.isfinite(v) or v<0: return None
        if any(m[key]>now for key in ('received','ts') if key in m): return None
        return m
    except (OSError, ValueError, TypeError, KeyError, OverflowError, RecursionError): return None


def is_fresh(m, now):
    return bool(m) and all(0<=now-m[key]<=TTL for key in ('received','ts') if key in m)


def peer_stats(live, sources, established):
    """Whitelist the optional detail; never let a bad extension hide valid legacy counts."""
    peers = live.get('tcp_peers')
    partial = live.get('tcp_peers_truncated', False)
    if (not isinstance(peers, list) or len(peers) > 128 or type(partial) is not bool
            or sources is None or established is None or len(peers) > sources):
        return {}
    if partial != (len(peers) < sources):
        return {}
    result, seen, connections, entries = [], set(), 0, 0
    for peer in peers:
        if not isinstance(peer, dict): return {}
        ip, n, ports = peer.get('ip'), peer.get('count'), peer.get('ports')
        if not isinstance(ip, str) or len(ip)>45 or '%' in ip: return {}
        try: addr = ipaddress.ip_address(ip)
        except ValueError: return {}
        if (ip != str(addr) or addr.is_loopback or addr.is_unspecified or getattr(addr, 'ipv4_mapped', None)
                or ip in seen or type(n) is not int or not 0 < n <= established or not isinstance(ports, list)):
            return {}
        entries += len(ports)
        if entries > 512: return {}
        port_set, port_total = set(), 0
        for pair in ports:
            if not isinstance(pair, list) or len(pair)!=2: return {}
            port, value = pair
            if (type(port) is not int or not 1 <= port <= 65535 or port in port_set
                    or type(value) is not int or not 0 < value <= n): return {}
            port_set.add(port)
            port_total += value
        if port_total != n: return {}
        seen.add(ip)
        connections += n
        result.append({'ip':ip, 'count':n, 'ports':ports})
    if connections + (sources-len(peers)) > established or (not partial and connections != established):
        return {}
    return {'tcp_peers':result, 'tcp_peers_truncated':partial}


def node_stats(mdir, nid, now):
    """Only display live values when this snapshot satisfies the scheduling TTL."""
    snap=last_metric(mdir,nid,now)
    fresh=is_fresh(snap,now)
    live=snap if fresh else {}
    def count(key):
        n=live.get(key)
        return n if type(n) is int and 0<=n<=2**53-1 else None
    sources, established = count('tcp_source_ips'), count('tcp_established')
    clients = count('tcp_client_ips')
    return {'id':nid,'health':'fresh' if fresh else 'stale' if snap else 'unknown',
            'received':snap['received'] if snap else None,
            'rx_mbps':live.get('rx_mbps'),'tx_mbps':live.get('tx_mbps'),
            'tcp_established':established,'tcp_source_ips':sources,'tcp_client_ips':clients, **peer_stats(live,sources,established)}


def stats(rows,mdir):
    now=time.time()
    nodes=[node_stats(mdir,row['id'],now) for row in rows]
    return {'nodes':nodes,'total':len(nodes),
            'healthy':sum(row['state']=='active' and n['health']=='fresh' for row,n in zip(rows,nodes))}


def metric(mdir, nid, now=None):
    now=time.time() if now is None else now
    m=last_metric(mdir,nid,now)
    return m if is_fresh(m,now) else None


def capacity(value):
    if not re.fullmatch(r'(?:0|[1-9][0-9]{0,5})(?:\.[0-9]{1,3})?',value) or not .1<=float(value)<=100000:
        raise Problem('容量须为 0.1–100000 之间的数字，最多三位小数。')
    return float(value)


def weightf(value):
    if not re.fullmatch(r'(?:[1-9][0-9]{0,2})', str(value)) or not 1<=int(value)<=100:
        raise Problem('权重须为 1–100 的整数。')
    return int(value)


def register(root, f):
    nid,name,ip,cap=f['id'],f['name'].strip(),f['ip'],capacity(f['capacity'])
    weight=weightf(f.get('weight','1'))
    if not ID.fullmatch(nid): raise Problem('标识须由小写字母开头，只能含小写字母、数字与短横线，最多 32 位。')
    if not 1<=len(name)<=40 or not name.isprintable(): raise Problem('名称须为 1–40 个可打印字符。')
    try:
        addr=ipaddress.IPv4Address(ip)
        if not addr.is_global or addr.is_multicast or addr.is_reserved or addr in ipaddress.IPv4Network('192.0.0.0/24') and ip not in ('192.0.0.9','192.0.0.10') or addr in ipaddress.IPv4Network('192.88.99.0/24'):
            raise ValueError
    except ValueError: raise Problem('请输入可全球路由的单播 IPv4 地址。') from None
    code=secrets.token_urlsafe(24); now=time.time()
    with connection(root/'nodes.sqlite') as n:
        try: n.execute('INSERT INTO nodes(id,name,ip,capacity,weight,state,token_hash,enroll_hash,enroll_until,created) VALUES(?,?,?,?,?,?,?,?,?,?)',(nid,name,str(addr),cap,weight,'pending',None,digest(code),now+600,now))
        except sqlite3.IntegrityError: raise Problem('标识或 IPv4 已占用（含已删除记录）；未覆盖原节点。',409) from None
    return code


def change(root, mdir, op, f):
    nid=f['id']; code=None
    if not ID.fullmatch(nid): raise Problem('无效的节点标识。')
    with connection(root/'nodes.sqlite') as n:
        n.execute('BEGIN IMMEDIATE')
        row=n.execute('SELECT * FROM nodes WHERE id=?',(nid,)).fetchone()
        if not row or row['state']=='deleted': raise Problem('节点不存在或已删除。',404)
        state=row['state']; now=time.time()
        if op=='enable':
            if state not in ('pending','draining'): raise Problem('该节点已启用。',409)
            if not row['token_hash']: raise Problem('先完成节点配对，再启用。',409)
            if not metric(mdir,nid,now): raise Problem('上报缺失或超出 15 秒，请检查采集服务后重试。',409)
            n.execute("UPDATE nodes SET state='active' WHERE id=?",(nid,))
        elif op in ('drain','delete'):
            if op=='drain' and state!='active': raise Problem('只有已启用节点可以停用。',409)
            if op=='delete' and f['confirm']!=nid: raise Problem('删除前请准确输入节点标识。')
            # Fail closed for ANY active removal if no alternative is provably healthy.
            if state=='active' and not any(metric(mdir,r[0],now) for r in n.execute("SELECT id FROM nodes WHERE state='active' AND id!=?",(nid,))):
                raise Problem('未发现其他健康且已启用的节点；为保护服务，本次操作未执行。',409)
            if op=='delete': n.execute("UPDATE nodes SET state='deleted',ip=NULL,token_hash=NULL,enroll_hash=NULL,enroll_until=NULL WHERE id=?",(nid,))
            else: n.execute("UPDATE nodes SET state='draining' WHERE id=?",(nid,))
        elif op=='reissue':
            if state!='pending' or row['token_hash']: raise Problem('仅未配对的待启用节点可重发配对码。',409)
            code=secrets.token_urlsafe(24)
            n.execute('UPDATE nodes SET enroll_hash=?,enroll_until=? WHERE id=?',(digest(code),now+600,nid))
        elif op=='capacity': n.execute('UPDATE nodes SET capacity=? WHERE id=?',(capacity(f['capacity']),nid))
        elif op=='weight': n.execute('UPDATE nodes SET weight=? WHERE id=?',(weightf(f['weight']),nid))
        else: raise Problem('不支持的操作。')
        n.commit()
    return code
