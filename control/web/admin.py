#!/usr/bin/env python3
import argparse
import getpass
import hashlib
import hmac
import json
from http.cookies import SimpleCookie, CookieError
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import os
from pathlib import Path
import re
import secrets
import sqlite3
import sys
import threading
import time
from urllib.parse import parse_qsl
import store as s
import views as v

CSS = Path(__file__).with_name('style.css').read_bytes()
LIVE_JS = Path(__file__).with_name('live.js').read_bytes()
STATS_PATH=v.P+'stats.json'
NODE_STATS=re.compile(re.escape(v.P)+r'node/([a-z][a-z0-9-]{0,31})/stats\.json\Z')
SID='__Secure-tkadmin'; PRE='__Secure-tklogin'
FIELDS={'login':{'username','password'},'logout':set(),'create':{'id','name','ip','capacity','weight'},'enable':{'id'},'drain':{'id'},'reissue':{'id'},'delete':{'id','confirm'},'capacity':{'id','capacity'},'weight':{'id','weight'}}

def cookie(k,val,age): return f'{k}={val}; Path=/tk-admin/; Max-Age={age}; Secure; HttpOnly; SameSite=Strict'

class Server(ThreadingHTTPServer):
    daemon_threads=True
    allow_reuse_address=True
    def __init__(self,addr,root,metrics):
        self.root,self.metrics=root,metrics
        self.key=secrets.token_bytes(32)
        self.slots=threading.BoundedSemaphore(24)
        super().__init__(addr,Handler)
    def process_request(self,request,addr):
        if self.slots.acquire(False):
            try: super().process_request(request,addr)
            except BaseException:
                self.slots.release(); raise
        else: self.shutdown_request(request)
    def process_request_thread(self,request,addr):
        try: super().process_request_thread(request,addr)
        finally: self.slots.release()
    def handle_error(self,*args): pass

class Handler(BaseHTTPRequestHandler):
    server_version='TK'; sys_version=''; timeout=8
    def log_message(self,*args): pass
    def send_error(self,code,message=None,explain=None): self.out(code,v.error('请求格式或操作无效。'))
    def out(self,code,body,typ='text/html; charset=utf-8',cookies=(),location=None):
        raw=body if isinstance(body,bytes) else body.encode(); self.close_connection=True
        self.send_response(code)
        for k,val in [('Content-Type',typ),('Content-Length',str(len(raw))),('Cache-Control','private, no-store, max-age=0'),('Referrer-Policy','same-origin'),('X-Content-Type-Options','nosniff'),('X-Frame-Options','DENY'),('Content-Security-Policy',"default-src 'none'; style-src 'self'; script-src 'self'; connect-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"),('Connection','close')]: self.send_header(k,val)
        for c in cookies: self.send_header('Set-Cookie',c)
        if location: self.send_header('Location',location)
        if code==429: self.send_header('Retry-After','300')
        self.end_headers()
        if self.command!='HEAD': self.wfile.write(raw)
    def cookies(self):
        try:
            c=SimpleCookie(); c.load(self.headers.get('Cookie','')); return {k:m.value for k,m in c.items()}
        except CookieError: return {}
    def mac(self,nonce): return hmac.new(self.server.key,nonce.encode(),hashlib.sha256).hexdigest()
    def route(self,post):
        allowed={'203.0.113.10:6543',f'127.0.0.1:{self.server.server_port}', f'localhost:{self.server.server_port}'}
        if len(self.headers.get_all('Host',[]))!=1 or self.headers['Host'] not in allowed: raise s.Problem('未知请求主机。',400)
        if not self.path.startswith(v.P) or '?' in self.path or '#' in self.path: raise s.Problem('未找到此页面。',404)
        path=self.path[len(v.P):]; root=self.server.root; md=self.server.metrics
        real=self.headers.get_all('X-Real-IP',[])
        if self.client_address[0]!='127.0.0.1' or len(real)!=1: raise s.Problem('请求须经管理网关。',403)
        peer=s.canonical_peer(real[0])
        if s.is_locked(root,peer): raise s.Problem(s.LOCK_MESSAGE,423)
        if not post and path=='style.css': return self.out(200,CSS,'text/css; charset=utf-8')
        if not post and path=='live.js': return self.out(200,LIVE_JS,'text/javascript; charset=utf-8')
        node_stats = NODE_STATS.fullmatch(self.path)
        is_stats = path == 'stats.json' or node_stats is not None
        ck=self.cookies(); sid=ck.get(SID,''); csrf=s.session(root,sid,touch=not is_stats)
        if not post:
            if is_stats:
                if not csrf: raise s.Problem('请重新登录管理端。',401)
                with s.connection(root/'nodes.sqlite') as con:
                    if node_stats:
                        rows=con.execute("SELECT id,state FROM nodes WHERE state!='deleted' AND id=?",(node_stats[1],)).fetchall()
                    else:
                        rows=con.execute("SELECT id,state FROM nodes WHERE state!='deleted' ORDER BY created,id").fetchall()
                return self.json(200,s.stats(rows,md))
            if path in ('','login') and not csrf:
                nonce=str(int(time.time()))+'.'+secrets.token_urlsafe(24)
                return self.out(200,v.login(self.mac(nonce)),cookies=[cookie(PRE,nonce,600)])
            if not csrf: return self.out(303,'',location=v.P)
            if path in ('','login'):
                with s.connection(root/'nodes.sqlite') as con:
                    rows=con.execute("SELECT id,name,ip,capacity,weight,state,token_hash IS NOT NULL AS paired FROM nodes WHERE state!='deleted' ORDER BY created,id").fetchall()
                return self.out(200,v.dashboard(rows,md,csrf))
            if path=='new': return self.out(200,v.new(csrf))
            if path.startswith('node/') and s.ID.fullmatch(path[5:]):
                with s.connection(root/'nodes.sqlite') as con: row=con.execute("SELECT * FROM nodes WHERE id=? AND state!='deleted'",(path[5:],)).fetchone()
                if row: return self.out(200,v.detail(row,md,csrf))
            raise s.Problem('未找到此页面。',404)
        if path not in FIELDS: raise s.Problem('不支持此操作。',404)
        origin=self.headers.get('Origin'); host=self.headers['Host']
        origins={v.ORIGIN} if host=='203.0.113.10:6543' else {'http://'+host}
        if origin is not None and origin not in origins: raise s.Problem('请求来源不符。',403)
        if self.headers.get('Sec-Fetch-Site')=='cross-site': raise s.Problem('拒绝跨站提交。',403)
        if path!='login' and not csrf: raise s.Problem('请先登录管理端。',403)
        if self.headers.get_all('Content-Type')!=['application/x-www-form-urlencoded'] or self.headers.get('Transfer-Encoding') is not None: raise s.Problem('仅接收标准表单。',415)
        lens=self.headers.get_all('Content-Length',[])
        if len(lens)!=1 or not re.fullmatch(r'[0-9]{1,8}',lens[0]) or not 1<=int(lens[0])<=4096: raise s.Problem('表单大小无效。',413)
        buf=self.rfile.read(int(lens[0]))
        if len(buf)!=int(lens[0]): raise s.Problem('表单不完整。')
        try: pairs=parse_qsl(buf.decode('ascii'),keep_blank_values=True,strict_parsing=True,max_num_fields=8,errors='strict')
        except (ValueError,UnicodeError): raise s.Problem('无法读取表单。') from None
        f=dict(pairs)
        if len(f)!=len(pairs) or set(f)!=(FIELDS[path]|{'csrf'}): raise s.Problem('字段无效。不要提交 SSH 密码或额外字段。')
        if path=='login':
            nonce=ck.get(PRE,'')
            if not re.fullmatch(r'[0-9]{10}\.[A-Za-z0-9_-]{32}',nonce) or not 0<=time.time()-int(nonce.split('.')[0])<=600: raise s.Problem('登录页已失效，请重新打开。',403)
            csrf=self.mac(nonce)
        if not re.fullmatch('[A-Za-z0-9_-]{43,64}',f['csrf']) or not hmac.compare_digest(csrf,f['csrf']): raise s.Problem('表单已失效，请重新打开页面。',403)
        if path=='login':
            fresh=s.secure_login(root,f['username'],f['password'],peer)
            return self.out(303,'',cookies=[cookie(PRE,'',0),cookie(SID,fresh,8*3600)],location=v.P)
        if path=='logout':
            with s.connection(root/'admin-auth.sqlite') as con: con.execute('DELETE FROM sessions WHERE sid=?',(s.digest(sid),))
            return self.out(303,'',cookies=[cookie(SID,'',0)],location=v.P)
        code=s.register(root,f) if path=='create' else s.change(root,md,path,f)
        if code: return self.out(200,v.paired(f['id'],code,csrf))
        return self.out(303,'',location=v.P if path=='delete' else v.P+'node/'+f['id'])
    def json(self,code,data):
        self.out(code,json.dumps(data,ensure_ascii=False,allow_nan=False,separators=(',',':')),'application/json; charset=utf-8')
    def failure(self,code,message):
        if self.path==STATS_PATH or NODE_STATS.fullmatch(self.path): return self.json(code,{'error':message})
        self.out(code,v.error(message))
    def dispatch(self,post):
        try: self.route(post)
        except s.Problem as e: self.failure(e.status,str(e))
        except (sqlite3.Error,OSError,RuntimeError): self.failure(503,'存储暂不可用，请稍后重试或联系管理员。')
    def do_GET(self): self.dispatch(False)
    def do_POST(self): self.dispatch(True)

def main():
    os.umask(0o077)
    p=argparse.ArgumentParser(description='TK 节点管理端'); p.add_argument('action',choices=['init','serve','unlock-ip','passwd']); p.add_argument('--ip'); p.add_argument('--data-dir',type=Path,default=s.ROOT); p.add_argument('--metrics-dir',type=Path,default=s.METRICS); args=p.parse_args(); root=args.data_dir.absolute()
    if args.action=='init':
        if sys.stdin.isatty(): pw=getpass.getpass('管理员初始密码（输入不回显）: ')
        else:
            raw=sys.stdin.buffer.readline(259)
            if len(raw)>258 or sys.stdin.buffer.read(1): raise SystemExit('请仅经标准输入提供一行强随机密码。')
            pw=raw.rstrip(b'\r\n').decode('utf8')
        s.initialize(root,pw); print('已初始化。管理员用户名：admin。未输出密码。'); return
    auth=root/'admin-auth.sqlite'
    if auth.is_symlink() or not auth.is_file() or auth.stat().st_mode & 0o077: raise SystemExit('管理员数据库缺失或权限不安全，应为 0600。')
    s.migrate_auth(root)
    s.migrate_nodes(root)
    if args.action=='unlock-ip':
        peer=s.canonical_peer(args.ip)
        with s.connection(auth) as con:
            changed=con.execute('DELETE FROM ip_login WHERE peer=?',(peer,)).rowcount
        print('已清除该 IP 的锁定或计数。' if changed else '该 IP 没有锁定或失败记录。'); return
    if args.action=='passwd':
        first=getpass.getpass('输入新管理员密码: ')
        if first!=getpass.getpass('确认新密码: '): raise s.Problem('密码不一致。')
        s.change_password(root,first); print('密码已更换；所有旧会话已注销。'); return
    with s.connection(auth) as con: con.execute('SELECT verifier FROM admin WHERE id=1').fetchone()
    with s.connection(root/'nodes.sqlite') as con: con.execute('SELECT id FROM nodes LIMIT 0')
    with Server(('127.0.0.1',18111),root,args.metrics_dir.absolute()) as srv:
        print('管理端监听 127.0.0.1:18111/tk-admin/，仅供受信 HTTPS 反代。',flush=True); srv.serve_forever()
if __name__=='__main__':
    try: main()
    except (s.Problem,FileExistsError,ValueError,sqlite3.Error,OSError,RuntimeError): sys.exit('操作未完成：请检查输入、已有文件、权限或端口；未覆盖管理员凭据。')
