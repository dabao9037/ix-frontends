# ix-frontends

两台小机器做权威 DNS 前置，按「哪个出口对当前客户端更快」动态返回 A 记录。没有 Anycast、没有 GeoIP 库，只看真实吞吐。

```
                客户端 DNS 查询
                       │  委派 NS = ns-tk.example.com
                       ▼
        ┌──────────────┐          ┌──────────────┐
        │  前置 A       │          │  前置 B       │
        │  PowerDNS     │          │  PowerDNS     │
        │  + pipe 后端  │          │  + pipe 后端  │
        └──────┬───────┘          └──────┬───────┘
               │  choose(source_ip)       │
               └──────────┬───────────────┘
                          ▼
                 绑定库 bind.sqlite
                 （源 IP → 节点，5 小时）
                          ▲
             每 5 秒 HTTPS 上报网卡与 TCP 连接数
                          │
                 ┌────────┴────────┐
                 │  节点 agent      │
                 └─────────────────┘
```

控制面跑在前置 A 上：面板、上报接收器、采集器、推送，都是 systemd 常驻。

## 目录

| 路径 | 内容 |
|---|---|
| `select/` | PowerDNS pipe 后端与选择策略（核心） |
| `control/web/` | 管理面板：登录、节点注册、实时指标 |
| `control/receiver/` | 节点上报接收器、本机采集器 |
| `control/node/` | 节点安装器与被复用的 `policy.py` |
| `agent/` | 节点侧上报程序（只用标准库） |
| `deploy/systemd/` | 六个常驻单元的参考写法 |
| `deploy/nft/` | 22 端口白名单模板 |
| `docs/` | 原理、部署、运维 |

## 怎么选

- **键**：权威侧看到的 DNS 源 IP。不信任 ECS，也不信任任何转发头。
- **初始指向**：比较两台最近 5 秒的 `max(RX, TX)`，选大的。
- **粘性**：一次绑定保持 5 小时，避免来回切。
- **提前改绑**：当前 ≥ 8 Mbps、另一台 ≤ 2 Mbps，且连续 3 个 5 秒窗口都成立，才提前切。
- **TTL**：30 秒。切换后最迟半分钟生效。

没有可用数据时不猜：宁可返回失败，也不返回一个可能更慢的节点。

## 快速部署

详细步骤见 [`docs/deploy.md`](docs/deploy.md)。最小路径：

1. 两台 Ubuntu 22.04，装 PowerDNS + pipe 后端，只监听本机。
2. 把 `select/` 放到 `/opt/tk-select/`，改 `ZONE`、`ZID`、`HOSTS` 三个常量。
3. 起 `tk-receiver`（443 上报）、`tk-panel-api`（本机指标）、`tk-admin-web`（面板）。
4. 面板里生成一次性注册码，在节点上跑 `install.sh --server https://… --node …`。
5. 父区把子区委派给 `ns-tk.example.com`，胶水记录指向前置 A。

## 边界

- 只对配置的无签名子区做权威，不提供递归。
- 面板与上报共用 443 网关，按 Host/路径分流；管理口另开 6543。
- 节点只出站，不监听任何端口。
- 所有示例里的 `203.0.113.x`、`example.com` 都是占位，换成自己的即可。

## License

MIT
