# 部署

两台 Ubuntu 22.04（前置 A = 控制面，前置 B = 纯节点），以下命令都在 root 下执行。

## 0. 先改的常量

| 文件 | 常量 | 说明 |
|---|---|---|
| `select/backend.py` | `ZONE` / `ZID` | 你委派的子区名、PowerDNS 里的 zone id |
| `select/backend.py` | `STATIC` | SOA / NS，`probe.` 那条是探活记录 |
| `control/node/policy.py` | `HOSTS` | 两台前置的公网 IP |
| `control/web/admin.py` | `allowed` | 面板对外 Origin，格式 `IP:6543` |

示例里的 `203.0.113.10/11`、`example.com` 全部是占位。

## 角色与机器

- **解析机**：装面板 + PowerDNS，回答查询。机器本身默认不是出口。
- **出口前置**：只装 agent 上报；在面板注册后才会被返回。
- 可以把两者装在同一台，但那是两个独立安装步骤——出口身份来自面板注册，不是来自「装了面板」。
- 接收器按节点区分：`TK_NODE_ID=<节点id>` 决定它接受哪个节点、读哪份 token（`/etc/tk-receiver/<id>.token`）、写哪份快照。

## 1. 目录与账号

```bash
install -d -m 0755 /opt/tk-panel/{web,nodes} /opt/tk-push /opt/tk-select
install -d -m 0700 /var/lib/tk-admin /var/lib/tk-select
install -d -m 0755 /run/tk-receiver /run/tk-sampler /run/tk-panel-aggregate /run/tk-panel-metrics

useradd --system --user-group --no-create-home --shell /usr/sbin/nologin tkpanel
useradd --system --user-group --no-create-home --shell /usr/sbin/nologin tk-receiver
useradd --system --user-group --no-create-home --shell /usr/sbin/nologin tk-sampler
```

把 `select/` 放到 `/opt/tk-select/`，`control/web/` → `/opt/tk-panel/web/`，
`control/node/` → `/opt/tk-panel/nodes/`，`control/receiver/` → `/opt/tk-push/`。

`select/backend.py` 会用 `sys.path` 找 `/opt/tk-panel/nodes/policy.py`，两头路径要一致。

## 2. PowerDNS

```bash
apt install -y pdns-server pdns-backend-pipe
```

`/etc/powerdns/pdns.d/zz-ix.conf`（片段，不要整份覆盖主配置）：

```
module-dir=/usr/lib/x86_64-linux-gnu/pdns
launch=pipe,bind
pipe-command=/opt/tk-select/backend.py
pipe-abi-version=1
bind-config=/opt/tk-select/bind-zones.conf
cache-ttl=0
query-cache-ttl=0
negquery-cache-ttl=0
zone-cache-refresh-interval=0
disable-axfr=yes
webserver=no
api=no
```

区域文件最小内容（`ix.test.zone`）：

```
$TTL 60
@   IN SOA ns-tk.example.com. hostmaster.example.com. (2 3600 900 86400 60)
@   IN NS  ns-tk.example.com.
```

父区把子区委派给 `ns-tk.example.com`，胶水 A 指向前置 A，然后：

```bash
systemctl restart pdns
dig +short @203.0.113.10 tk.example.com
```

## 3. 控制面

```bash
cp deploy/systemd/*.service /etc/systemd/system/
systemctl daemon-reload

# 首次初始化：生成管理员口令与初始凭据，只打印一次
runuser -u tkpanel -- python3 -B /opt/tk-panel/web/admin.py init
systemctl enable --now tk-panel-api tk-receiver tk-panel-collector tk-admin-web
```

面板本体只监听 `127.0.0.1:18111`，由 443/6543 的网关反代；网关按路径分流：

- `/tk-admin/*` → 面板
- `/v1/*` → 上报接收器

`tk-admin-gateway.service` 起的时候用的是自带 nginx 二进制和 `/etc/tk-panel-gateway/nginx.conf`，按你的环境改路径，或者换成系统 nginx。

## 4. 节点

面板里给节点生成一次性注册码（15 分钟有效），然后在前置 B 上：

```bash
curl -fsSL https://203.0.113.10/install.sh -o /tmp/install.sh
sh /tmp/install.sh --server https://203.0.113.10 --node ix-b
# 交互输入注册码
```

安装器做四件事：建 `tk-node-agent` 用户、写 `/etc/tk-node-agent/config.json`（0640）、
装 `/usr/local/lib/tk-node-agent/agent.py`、起 `tk-node-agent.service`。
节点**只出站**，不监听端口，也不读任何入站流量。

## 4b. 绑定计数（多台解析机时必做）

```bash
install -d -m 0755 /run/tk-bindings
install -d -m 0700 /etc/tk-bindings
head -c 48 /dev/urandom | base64 > /etc/tk-bindings/token && chmod 600 /etc/tk-bindings/token

cp deploy/systemd/tk-bindingsd.service /etc/systemd/system/
cp deploy/systemd/tk-bindings-report.{service,timer} /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now tk-bindingsd tk-bindings-report.timer
```

单机部署不用起 `bindingsd`：设 `TK_PANEL_URL` 为空，reporter 直接把计数写到 `/run/tk-bindings/counts.json`。
多机部署时，面板侧起 `bindingsd`，各解析机设 `TK_PANEL_URL=https://<面板>` 并放同一份 token。

## 5. 验收

```bash
# 面板能看到两台在线、每 5 秒更新
curl -s http://127.0.0.1:18111/tk-admin/stats.json -b cookie.txt | head

# 解析：两个不同源应各自拿到当前更快的节点
dig +short @203.0.113.10 tk.example.com
dig +short @203.0.113.11 tk.example.com

# 探活
dig +short @203.0.113.10 probe.tk.example.com
```

## 6. 加固

- 22 端口白名单：`deploy/nft/ssh-allow.nft`，只放行你的运维出口；先保留一个已登录会话再 `nft -f`，出问题用云控制台回滚。
- 面板：连续 5 次密码错误按来源 IP 持久锁定，`admin.py unlock-ip --ip <IP>` 精确解封。
- 上报：节点 token 只存在本机 `/etc/tk-node-agent/config.json`，权限 0640，属主是服务账号。
- 证书：面板与上报共用 443，证书换新只重载网关，不动 PowerDNS。

## 7. 回滚

```bash
systemctl disable --now tk-admin-gateway tk-admin-web tk-panel-api tk-receiver tk-panel-collector
# PowerDNS 去掉 pipe 片段，恢复原 launch 配置后 restart pdns
rm -rf /opt/tk-* /var/lib/tk-*   # 确认没有别的服务在用再删
```
