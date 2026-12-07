# 原理

## 为什么不用 Anycast / GeoDNS

这两台机器是普通 VPS，没有 BGP，也没有可靠的客户端地理信息。能测的只有一件事：**过去几秒，哪台机器的出口更闲**。所以整套逻辑就围绕这个信号做，宁可在数据不足时失败，也不猜。

## 数据从哪来

0. 节点必须先在面板里创建并完成配对（一次性注册码 → 64 位 token），注册表里没有预置节点；解析机自己不例外。
1. 节点上的 `tk-node-agent` 每 5 秒采样一次非回环网卡的 `rx_bytes` / `tx_bytes`，算出 Mbps；顺带统计本机 ESTABLISHED TCP 数与去重来源。
2. 通过 HTTPS POST 到控制面 `/v1/nodes/<id>/metrics`，带节点自己的 token。
3. 接收器校验：token 哈希、`ts` 在 ±60 秒内、body ≤ 2 KB、同一 boot 序号递增。
4. 采集器把最新的两份样本落成 `/run/tk-sampler/metrics.json`，超过 15 秒的样本视为过期。

节点只出站，不监听端口；控制面从不主动连节点。

## 怎么选

`choose(source_ip)` 的输入只有「权威侧看到的 DNS 源 IP」，不看 ECS、不看 X-Forwarded-For。算法（`control/node/policy.py`）：

1. 从节点表取 `active` 的机器，读 15 秒内的样本，算 `load / capacity` 作为占用率；另外要求该节点的上报文件 `/run/tk-panel-metrics/<id>.json` 落盘时间在 **15 秒**内（三次上报周期），连续三次没上报才撤下，恢复上报后下一次查询自动回到池子。
2. 已有绑定且未满 **5 小时**：保留；但原节点一掉线（15 秒无上报）老绑定立即失效，改选其它可用节点。除非当前节点占用率 ≥ 0.8、且连续 3 个窗口都这么高，同时有另一台 ≤ 0.2 且连续 3 个窗口都这么低，**且当前节点连接 IP 数 ≥2**（转走一个后仍剩 ≥1；只有 1 个连接就不转）——这时才让给空闲节点。
3. 没有绑定或已过期，分两级：
   - **优先空机**：最近 5 小时内没有任何活跃绑定的节点先接；多台都空，按占用率最低、再按源 IP 哈希。
   - **全都有客**：所有节点 5 小时内都有绑定时，选占用率最低的，再按哈希。
4. 打平时看权重：连接 IP 数相同后比较负载（Mbps），相差 **10% 以内**时权重高的节点优先；超过 10% 仍选负载低的。权重在面板节点设置里改，1–100，默认 1。
5. 活跃绑定数由各解析机每 5 秒上报给面板汇总（`bindingsd`），全局口径；面板数据超过 15 秒没更新，退回本地绑定数。
6. 没有任何可用节点：返回 `None`，pipe 后端回空的 A 记录（NODATA），客户端拿不到地址——不会回一个可能不可用的 IP。
7. `draining` 节点不再接新客户端，但老绑定活到过期。

早期实现（`control/receiver/collector.py`，保留作回退）用另一套判据：两台网卡 Mbps 直接比，当前 ≥ 8 Mbps、另一台 ≤ 2 Mbps，连续 3 个 5 秒窗口才提前切。两种实现的粘性都是 5 小时。

## 本机监控

每台前置跑 `control/node/monitor.py`（unit `tk-monitor.service`），每 30 秒采一次网卡收发和到权威 NS 的 DNS 往返：

- 带宽利用率 ≥80% 连续 3 次、或 ≥95% 一次，记 `bw_high` / `bw_crit`，回落记 `bw_ok`；
- DNS 往返 >300ms 记 `dns_slow`，超时记 `dns_timeout`，恢复记 `dns_ok`；
- 只在状态变化时写一条 JSON 到 journald，不逐次刷；`journalctl -u tk-monitor -f` 看实时。

配置在 `/etc/tk-monitor.json`（id、iface、capacity、dns、zone），容量改了要同步。

## 数据模型

`/var/lib/tk-admin/nodes.sqlite`：

| 表 | 关键列 |
|---|---|
| `nodes` | id、name、ip、capacity、state（pending/active/draining/deleted）、token_hash、enroll_hash、enroll_until |
| `ip_login` | 登录失败计数与锁定时间（按来源 IP） |

`/var/lib/tk-select/bind.sqlite`：

| 表 | 关键列 |
|---|---|
| `bindings` | source（DNS 源 IP，主键）、host、assigned |

绑定表上限 65536 行；满了先淘汰最老的过期行，淘汰不动就返回失败而不是硬写。

## 一致性与并发

- 选择与写入在 `BEGIN IMMEDIATE` 事务里做两遍读：第一遍不加锁，第二遍确认没被别人改过。
- SQLite 超时 0.4 秒，读不到就失败返回，不排队。
- PowerDNS 用 pipe 后端，`cache-ttl=0`，每次查询都走一遍选择；绑定命中时不写库。

## 面板

- 只监听 `127.0.0.1:18111`，由网关按路径反代到 443/6543。
- 登录：PBKDF2-HMAC-SHA256 + 随机盐；连续 5 次错误按来源 IP 持久锁定，管理员用 `admin.py unlock-ip --ip` 解。
- 列表与详情每 10 秒拉一次 `stats.json` 局部刷新，不整页重载，也不延长会话。
- 节点详情里的来源 IP / 端口明细只保留最新快照，超过 15 秒不返回旧明细。

## 失败时会发生什么

| 故障 | 表现 |
|---|---|
| 节点 agent 挂了 | 15 秒后判不可用，新客户端分到另一台，老绑定也立即改选；全部不可用时返回 NODATA |
| 控制面挂了 | 两台 PowerDNS 各自的选择器读不到新样本，新客户端拿不到答案；已绑定客户端继续按旧绑定回答 |
| 绑定库损坏 | `choose` 捕获 `sqlite3.Error` 返回 `None`，fail closed |
| 时钟漂移 | `ts` 超出 ±60 秒的样本直接丢弃，不会用于决策 |
