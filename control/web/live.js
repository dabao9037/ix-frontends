(() => {
  'use strict';
  const delay = 10000;
  const status = document.getElementById('live-status');
  const login = document.getElementById('live-login');
  const total = document.getElementById('total');
  const healthy = document.getElementById('healthy');
  const rows = new Map(Array.from(document.querySelectorAll('[data-node]'), el => [
    el.dataset.node, Object.fromEntries(Array.from(el.querySelectorAll('[data-field]'), f => [f.dataset.field, f]))
  ]));
  const text = (el, v) => { if (el && el.textContent !== String(v)) el.textContent = String(v); };
  const count = n => Number.isSafeInteger(n) && n >= 0;
  const rate = n => Number.isFinite(n) && n >= 0;
  const flags = new Map([['fresh', '上报正常'], ['stale', '上报超时'], ['unknown', '无有效上报']]);
  function clock(seconds) {
    if (!rate(seconds)) return '未知';
    return new Date((Math.floor(seconds) + 28800) * 1000).toISOString().slice(0, 19).replace('T', ' ') + '（北京时间）';
  }
  // Reuse server-rendered rows and key subsequent changes by IP. An identical
  // sample (even on the first poll) must not mutate the disclosure or its list.
  function renderPeers(fields, node) {
    const peers = node?.health === 'fresh' && Array.isArray(node.tcp_peers) ? node.tcp_peers : null;
    const note = node?.health === 'stale' ? '上报已过期，明细已隐藏。' : node?.health !== 'fresh' ? '暂无有效上报。' :
      !peers ? '本次上报未提供有效明细。' : node.tcp_peers_truncated ? '明细已截断，仅显示部分结果。' :
      peers.length ? '' : '当前无来源连接。';
    const list = fields.peer_list;
    const old = new Map(Array.from(list.children, row => [row.firstElementChild.textContent, row]));
    let next = list.firstElementChild;
    for (const peer of peers || []) {
      let row = old.get(peer.ip);
      if (!row) {
        row = document.createElement('li');
        row.append(document.createElement('code'), ' · ', document.createElement('span'), document.createElement('small'));
        row.children[0].textContent = peer.ip;
      }
      old.delete(peer.ip);
      text(row.children[1], `${peer.count} 条连接`);
      text(row.children[2], '本机端口：' + (peer.ports.map(([p, n]) => `${p}（${n} 条）`).join('、') || '未列出'));
      if (next !== row) list.insertBefore(row, next);
      next = row.nextElementSibling;
    }
    for (const row of old.values()) row.remove();
    text(fields.peer_note, note);
    if (fields.peer_note.hidden !== !note) fields.peer_note.hidden = !note;
    if (list.hidden !== !peers?.length) list.hidden = !peers?.length;
  }
  function render(fields, node, label, keepTime = false) {
    const fresh = node?.health === 'fresh';
    text(fields.health, label);
    const color = fresh ? 'good' : 'muted';
    if (fields.health.className !== color) fields.health.className = color;
    for (const key of ['rx_mbps', 'tx_mbps']) text(fields[key], fresh && rate(node[key]) ? node[key].toFixed(2) : '未知');
    for (const key of ['tcp_established', 'tcp_source_ips']) text(fields[key], fresh && count(node[key]) ? node[key] : '未知');
    renderPeers(fields, node);
    if (!keepTime) text(fields.received, clock(node?.received));
  }
  function unavailable(message) {
    rows.forEach(fields => render(fields, null, '当前状态未知', true));
    text(healthy, '未知'); text(total, '未知'); text(status, message);
  }
  async function poll() {
    const controller = new AbortController();
    const timeout = setTimeout(() => controller.abort(), 8000);
    let retry = true;
    try {
      const res = await fetch(status.dataset.url, {credentials: 'same-origin', mode: 'same-origin', redirect: 'error', cache: 'no-store', signal: controller.signal});
      if ([401, 403, 423].includes(res.status)) {
        retry = false;
        unavailable(res.status === 423 ? '此 IP 已被锁定，请联系管理员。' : res.status === 401 ? '登录已失效，实时更新已停止。' : '无权访问，实时更新已停止。');
        login.hidden = res.status !== 401;
        return;
      }
      if (!res.ok) throw new Error('stats unavailable');
      const data = await res.json();
      if (!Array.isArray(data.nodes) || !count(data.healthy) || !count(data.total) || data.total !== data.nodes.length || data.healthy > data.total) throw new Error('invalid stats');
      const nodes = new Map(data.nodes.map(n => [n.id, n]));
      for (const [id, fields] of rows) {
        const n = nodes.get(id);
        render(fields, n, n ? (flags.get(n.health) || '当前状态未知') : '节点已移除');
      }
      text(total, data.total); text(healthy, data.healthy);
      const changed = total && (rows.size !== nodes.size || [...rows.keys()].some(id => !nodes.has(id)));
      text(status, changed ? '节点名单有变；重新打开列表可查看最新名单。' : '每 10 秒更新实时指标。');
    } catch {
      unavailable('暂时无法获取实时指标，10 秒后重试。');
    } finally {
      clearTimeout(timeout);
      if (retry) setTimeout(poll, delay);
    }
  }
  setTimeout(poll, delay);
})();
