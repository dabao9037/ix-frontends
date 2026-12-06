from html import escape as esc
from datetime import datetime, timezone, timedelta
import time
from store import node_stats, stats

BEIJING=timezone(timedelta(hours=8))

def peer_block(m):
    peers = m.get('tcp_peers')
    rows = []
    for peer in peers or ():
        ports = '、'.join(f'{port}（{n} 条）' for port,n in peer['ports']) or '未列出'
        rows.append(f'<li><code>{esc(peer["ip"])}</code> · <span>{peer["count"]} 条连接</span>'
                    f'<small>本机端口：{ports}</small></li>')
    note = ('上报已过期，明细已隐藏。' if m['health']=='stale' else '暂无有效上报。' if m['health']!='fresh' else
            '本次上报未提供有效明细。' if peers is None else '明细已截断，仅显示部分结果。' if m.get('tcp_peers_truncated') else
            '' if peers else '当前无来源连接。')
    n = m['tcp_source_ips']
    nc = m.get('tcp_client_ips')
    return (f'<details class="peers"><summary>来源 IP 数：<span data-field="tcp_source_ips">{n if n is not None else "未知"}</span> · 明细</summary>'
            f'<div class="peer-body"><p data-field="peer_note"{ "" if note else " hidden"}>{note}</p>'
            f'<ul data-field="peer_list"{ "" if rows else " hidden"}>{"".join(rows)}</ul></div></details>')


def metric_block(m):
    fresh=m['health']=='fresh'
    label={'fresh':'上报正常','stale':'上报超时','unknown':'无有效上报'}[m['health']]
    def rate(key): return f'{m[key]:.2f}' if m[key] is not None else '未知'
    def count(key): return str(m[key]) if m[key] is not None else '未知'
    dt=datetime.fromtimestamp(int(m['received']),BEIJING) if m['received'] is not None else None
    clock=f'{dt:%Y-%m-%d %H:%M:%S}（北京时间）' if dt else '未知'
    return (f'<div data-node="{esc(m["id"],quote=True)}"><span data-field="health" class="{"good" if fresh else "muted"}">{label}</span>'
            f'<small>收 <span data-field="rx_mbps">{rate("rx_mbps")}</span> / 发 <span data-field="tx_mbps">{rate("tx_mbps")}</span> Mbps</small>'
            f'<small>TCP 已建立连接：<span data-field="tcp_established">{count("tcp_established")}</span></small>'
            f'{peer_block(m)}'
            f'<small>最后上报时间：<span data-field="received">{clock}</span></small></div>')


def live_status(nid=None):
    path = P + (f'node/{esc(nid,quote=True)}/' if nid else '') + 'stats.json'
    return f'<p class="sub" role="status"><span id="live-status" data-url="{path}">每 10 秒更新实时指标。</span> <a id="live-login" hidden href="{P}">重新登录</a></p>'
P='/tk-admin/'
ORIGIN='https://203.0.113.10:6543'
LABEL={'active':'已启用','pending':'待启用','draining':'已停用','deleted':'已删除'}

def hidden(k,v): return f'<input type="hidden" name="{esc(k)}" value="{esc(v, quote=True)}">'
def form(action,csrf,body,nid=None): return f'<form method="post" action="{P}{action}">{hidden("csrf",csrf)}{hidden("id",nid) if nid else ""}{body}</form>'
def button(text,style=''): return f'<button class="{style}" type="submit">{text}</button>'
def page(title,body,csrf=None,live=False):
    script=f'<script src="{P}live.js" defer></script>' if live else ''
    account=form('logout',csrf,button('退出','quiet')) if csrf else ''
    return f'''<!doctype html><html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{esc(title)} · TK 节点管理</title><link rel="stylesheet" href="{P}style.css">{script}</head><body><header><div class="bar"><a class="brand" href="{P}"><b>TK</b> 节点管理</a>{account}</div></header><main>{body}</main></body></html>'''

def login(token):
    body=form('login',token,'<label>用户名<input name="username" autocomplete="username" required maxlength="64"></label><label>管理员密码<input name="password" type="password" autocomplete="current-password" required maxlength="256"></label>'+button('登录管理端','primary'))
    return page('管理员登录','<section class="narrow"><h1>管理员登录</h1><p class="sub">使用管理端凭据登录。请勿输入服务器 SSH 密码。</p>'+body+'</section>')

def dashboard(rows,mdir,csrf):
    lines=[]; snap=stats(rows,mdir); healthy=snap['healthy']
    for row,metric in zip(rows,snap['nodes']):
        nid,name,ip,cap,state=row['id'],row['name'],row['ip'],row['capacity'],row['state']; w=row['weight']; n=esc(nid); met=metric_block(metric)
        pairing=' · 已配对' if state=='pending' and row['paired'] else ''
        lines.append(f'<article><div><strong>{esc(name)}</strong><small><code>{n}</code></small></div><div><span class="m-label">公网 IPv4</span><code>{esc(ip)}</code></div><div><span class="m-label">容量</span>{cap:g} Mbps</div><div><span class="m-label">权重</span>{w}</div><div><span class="status {state}">{LABEL[state]}{pairing}</span></div>{met}<a class="action" aria-label="管理 {n}" href="{P}node/{n}">管理</a></article>')
    body=f'<div class="intro"><div><h1>节点列表</h1><p class="sub">当前 <span id="total">{len(rows)}</span> 个节点，<span id="healthy">{healthy}</span> 个已启用且上报正常。</p>{live_status()}</div><a class="primary btn" href="{P}new">添加节点</a></div><section aria-label="节点列表"><div class="listhead"><span>节点 / 标识</span><span>公网 IPv4</span><span>容量</span><span>权重</span><span>调度状态</span><span>实时指标</span><span></span></div>'+(''.join(lines) or '<p>暂无节点，请添加第一个节点。</p>')+'</section>'
    return page('节点列表',body,csrf,live=True)

def back(): return f'<a class="back" href="{P}">返回节点列表</a>'
def new(csrf):
    fields='''<label>节点标识<input name="id" pattern="[a-z][a-z0-9\\-]{0,31}" maxlength="32" required placeholder="例如 tk3" autocomplete="off"></label><p class="hint">以小写字母开头，可使用数字及短横线；创建后不可更改。</p><label>显示名称<input name="name" maxlength="40" required placeholder="例如 广州三号"></label><label>公网 IPv4<input name="ip" inputmode="decimal" maxlength="15" required placeholder="节点的全球单播地址"></label><label>容量（Mbps）<input name="capacity" type="number" min="0.1" max="100000" step="0.001" required value="10"></label><label>权重<input name="weight" type="number" min="1" max="100" step="1" required value="1"></label><p class="hint">IP 数相同、负载相差 10% 以内时，权重高的节点优先。</p>'''
    return page('添加节点',back()+'<section class="narrow"><h1>添加节点</h1><p class="sub">保存后生成一次性配对码。配对并收到新鲜上报后，才可手动启用。</p>'+form('create',csrf,fields+button('创建并获取配对码','primary'))+'</section>',csrf)

def detail(row,mdir,csrf):
    nid=row['id']; st=row['state']; n=esc(nid); w=row['weight']; m=node_stats(mdir,nid,time.time())
    body=back()+f'<section class="narrow"><h1>{esc(row["name"])}</h1><p class="sub"><code>{n} · {esc(row["ip"])}</code> · {LABEL[st]}</p>'
    body+='<h2>上报与调度</h2>'+metric_block(m)+live_status(nid)
    if st!='active':
        if st=='pending' and not row['token_hash']:
            body+='<p>节点尚未配对。重新生成会立即作废之前的配对码。</p>'+form('reissue',csrf,button('重新生成配对码'),nid)
        body+=form('enable',csrf,button('启用节点','primary'),nid)
    else: body+='<p>停用后不再参与新调度。只有其他健康节点可接替时，才能停用。</p>'+form('drain',csrf,button('停用节点'),nid)
    body+='<h2>调度权重</h2>'+form('weight',csrf,f'<label>权重（1–100，越大越优先）<input type="number" min="1" max="100" step="1" name="weight" required value="{w}"></label>'+button('保存权重'),nid)
    body+='<h2>节点容量</h2>'+form('capacity',csrf,f'<label>容量（Mbps）<input type="number" min="0.1" max="100000" step="0.001" name="capacity" required value="{row["capacity"]:g}"></label>'+button('保存容量'),nid)
    body+='<details><summary>删除节点</summary><p>删除后凭据立即失效，原标识永久保留；如需重新添加同一 IP，请使用新标识，再配对并上报。</p>'+form('delete',csrf,f'<label>输入节点标识 <code>{n}</code> 确认<input name="confirm" maxlength="32" autocomplete="off" required></label>'+button('确认删除','danger'),nid)+'</details></section>'
    return page('节点设置',body,csrf,live=True)

def paired(nid,code,csrf):
    cmd=f'''work=$(mktemp -d) && curl --fail --silent --show-error --proto '=https' --tlsv1.2 {ORIGIN}/tk-agent/install.sh -o "$work/install.sh" && sh "$work/install.sh" --server {ORIGIN} --node {nid}'''
    body=back()+'<section class="narrow"><h1>配对节点</h1><p class="sub">在目标节点的 root 终端运行命令。仅在脚本提示时输入配对码。</p><h2>一次性配对码</h2><p>只在此页展示，有效期 10 分钟。丢失可在节点设置重新生成。</p><pre>'+esc(code)+'</pre><h2>安装命令</h2><pre>'+esc(cmd)+'</pre><p>收到上报后，回到节点设置启用。不要把配对码放入 URL、命令或聊天记录。</p></section>'
    return page('配对节点',body,csrf)

def error(msg): return page('操作未完成','<section class="narrow"><h1>操作未完成</h1><p>'+esc(msg)+'</p>'+back()+'</section>')
