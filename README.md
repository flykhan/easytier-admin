# EasyTier 共享节点管理页

一句话：**一个单文件、纯 Python 标准库写的 EasyTier 网页管理后台** —— 看节点状态、看对端、拉黑设备、轮换网络密钥，不用 SSH 上服务器敲命令。

## 截图

下面的图都是本地实例跑出来的。节点名、IP、Peer ID 全部是文档用示例数据
（`203.0.113.x` 属于 RFC 5737 文档地址段，`2001:db8::/32` 属于 RFC 3849 文档地址段），
不对应任何真实机器。

**中文**

![中文主页：本节点信息 + 对端列表 + 黑名单 + 密钥管理](docs/screenshot-zh.png)

**English**

![English dashboard](docs/screenshot-en.png)

**账号设置**（页面底部可折叠区块，也可以直接用 `#settings` 锚点展开）

![账号设置（中文）](docs/screenshot-settings-zh.png)

![Account settings (English)](docs/screenshot-settings-en.png)

---

## 功能

| 功能 | 说明 |
| --- | --- |
| 状态面板 | 服务是否 active、运行时长、重启次数、PID、EasyTier 版本 |
| 本节点信息 | 虚拟 IP、主机名、Peer ID、公网 IPv4/IPv6、UDP NAT 类型、网卡 IP、监听端口、网络名 / 私有模式 |
| 对端列表 | 每个对端的虚拟 IP、Cost（Local / p2p / relay）、延迟、丢包、收发字节、隧道协议、NAT、版本、Peer ID，10 秒自动刷新 |
| 中英双语 | 右上角切换中文 / English，选择记在 localStorage，也支持 `?lang=zh` / `?lang=en` 直接分享 |
| 设备管理（拉黑 / 取消拉黑） | 给对端虚拟 IP 写一条 EasyTier ACL 拒绝规则并重启服务；取消拉黑即删除规则 |
| 密钥管理 | 查看网络名与网络密钥（默认打码，可点「显示」），一键轮换 `network_secret` |
| 网页改登录账号 | 页面底部「设置」区块改用户名 / 密码：校验当前密码 + 12 位强度 + 弱口令黑名单 |
| 日志 | 页面内直接看最近 100 行 `journalctl -u <服务名>` |
| 重启服务 | 一键重启 EasyTier 并等待它回到 active |

### 改登录账号

页面底部有一个可折叠的「设置 / Settings」区块（也可以直接用 `#settings` 锚点展开），
里面可以改**用户名**和**密码**：

- 改之前必须填对当前密码（复用同一套 PBKDF2 校验），错了返回 403
- 新密码至少 **12 位**，不能和用户名相同，不能是纯数字，不能在常见弱口令黑名单里
- 两次输入不一致直接报错
- 新的 PBKDF2-SHA256 哈希原子写回 `.htpasswd`（权限 600），格式与 `set-password.py` 完全兼容
- 改完**立即生效**，不用重启服务

命令行兜底工具照样能用（见下面安装步骤第 2 步）。

### 关于「拉黑」的真实效果（重要）

EasyTier 2.6.4 **没有运行时的 kick / disconnect 子命令**，ACL 是配置文件驱动、**必须重启服务才生效**。
本页面的做法是：在节点配置文件里加一条 `[acl.acl_v1.chains.rules]`（`chain_type = 1` 入站、
`source_ips = 对端虚拟 IP/32`、`action = 2` Drop），然后重启服务。

生成的规则大概长这样（IP 用你自己的）：

```toml
[[acl.acl_v1.chains]]
name = "block_list"
chain_type = 1          # 1 = 入站链
enabled = true
default_action = 1      # 默认放行，只丢黑名单

[[acl.acl_v1.chains.rules]]
name = "block_10_144_144_1"
priority = 1000
action = 2              # 2 = Drop
source_ips = ["10.144.144.1/32"]
protocol = 5            # 5 = any
enabled = true
```

实测（两个 network namespace 实例做对照）：拉黑后 `ping` 100% 丢包，取消拉黑后恢复。
验证命中计数：`easytier-cli acl stats`，规则的 `pkts` / `bytes` 会开始增长。

**限制**：ACL 只作用于「经过本节点」的流量。如果两个对端之间打成了 p2p 直连，它们的流量不经过本节点，
拉黑**无法**阻断那部分直连流量；本节点自己承载的服务、以及必须经本节点转发 / 中继的流量会被拦住。
换句话说：拉黑能保证「这个设备用不了你这个共享节点」，但不能阻止它跟别的成员直接通信。
**想真正把所有设备踢下线，请用「轮换密钥」。**

---

## 前置条件

- Linux + systemd（`systemctl` 可用）
- [EasyTier](https://github.com/EasyTier/EasyTier) 已安装并跑起来（`easytier-core` + `easytier-cli`）
- Python **3.9+**（只用标准库，不需要 pip 装任何东西）
- nginx（可选，但**强烈建议**：用来上 HTTPS 和做 Basic Auth 之外的访问控制）

---

## 安装步骤

### 1. 放文件

```bash
sudo mkdir -p /opt/easytier-admin
sudo cp app.py set-password.py /opt/easytier-admin/
sudo chmod 755 /opt/easytier-admin/app.py /opt/easytier-admin/set-password.py
```

> 想放别的目录也行，只要同步改 systemd unit 里的 `ExecStart` / `WorkingDirectory`，
> 以及 `ET_ADMIN_PASSWD_FILE` 指向的口令文件路径。

### 2. 设登录密码

```bash
cd /opt/easytier-admin
sudo python3 set-password.py                 # 生成随机强密码，并打印出来
sudo python3 set-password.py 'MyPassw0rd'    # 或者用你自己指定的密码
sudo python3 set-password.py --show          # 只看当前用户名
```

写出的 `.htpasswd` 权限是 `600`，内容是 PBKDF2-SHA256 散列（**不存明文**），格式：

```
admin:$pbkdf2sha256$260000$<salt>$<hash>
```

改完**立即生效**（每个请求都会重新读文件），不用重启服务。

### 3. 改配置

先确认你的 EasyTier 节点实际情况，然后按需设置环境变量（默认值见下面的配置表）：

```bash
# 你的节点配置文件路径（默认 /etc/easytier/easytier.toml）
# 你的 systemd unit 名（默认 easytier）
# 你的 easytier-cli 路径（默认 /usr/local/bin/easytier-cli）
```

最省事的做法是直接编辑 systemd unit 里的 `Environment=` 行（见下一步）。

### 4. 装 systemd

```bash
sudo cp easytier-admin.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now easytier-admin
systemctl status easytier-admin
```

如果 EasyTier 不在 `easytier.service`，或者节点配置文件不是默认路径，编辑
`/etc/systemd/system/easytier-admin.service`，把注释掉的 `Environment=` 行打开改好：

```ini
Environment=ET_SERVICE_NAME=easytier
Environment=ET_CONFIG_FILE=/etc/easytier/easytier.toml
Environment=ET_SYSTEMD_UNIT=/etc/systemd/system/easytier.service
```

然后 `sudo systemctl daemon-reload && sudo systemctl restart easytier-admin`。

### 5. 配 nginx

```bash
sudo cp easytier.example.com.conf /etc/nginx/conf.d/easytier.example.com.conf
sudoedit /etc/nginx/conf.d/easytier.example.com.conf
```

要改的地方（文件里都用 `# <<<` 标出来了）：

1. `server_name` —— **2 处**，改成你的真实域名
2. `ssl_certificate` / `ssl_certificate_key` —— 改成你的证书路径
3. `access_log` / `error_log` —— 日志文件名跟着域名改
4. `proxy_pass http://127.0.0.1:11800;` —— 和 `ET_ADMIN_HOST` / `ET_ADMIN_PORT` 保持一致

```bash
sudo nginx -t && sudo systemctl reload nginx
```

### 6. 访问

打开 `https://你的域名/admin`，浏览器弹框输入第 2 步设的用户名和密码（默认用户名 `admin`）。

---

## 配置项

全部通过环境变量配置，没设置就用默认值。

| 环境变量 | 默认值 | 说明 |
| --- | --- | --- |
| `ET_ADMIN_HOST` | `127.0.0.1` | 管理页监听地址。**保持回环**，公网访问交给 nginx |
| `ET_ADMIN_PORT` | `11800` | 管理页监听端口，要和 nginx 的 `proxy_pass` 一致 |
| `ET_ADMIN_PASSWD_FILE` | `/opt/easytier-admin/.htpasswd` | Basic Auth 口令文件（用 `set-password.py` 生成，权限 600） |
| `ET_ADMIN_USER` | `admin` | Basic Auth 用户名 |
| `ET_ADMIN_REALM` | `EasyTier Admin` | 401 弹框里显示的 realm 文字 |
| `ET_SERVICE_NAME` | `easytier` | EasyTier 的 systemd unit **名**（用于 `systemctl is-active/restart`、`journalctl -u`） |
| `ET_SYSTEMD_UNIT` | `/etc/systemd/system/easytier.service` | unit **文件**路径（轮换密钥时要改里面的 `--network-secret`） |
| `ET_CONFIG_FILE` | `/etc/easytier/easytier.toml` | EasyTier 节点配置文件（ACL 规则写这里，密钥也可能在这里） |
| `ET_EASYTIER_CLI` | `/usr/local/bin/easytier-cli` | `easytier-cli` 的绝对路径 |
| `ET_RPC_PORTAL` | `127.0.0.1:15888` | `easytier-cli` 的 RPC 端口 |
| `ET_BLACKLIST_STATE_FILE` | `<脚本目录>/.blacklist.json` | 黑名单状态文件（额外存主机名用于展示） |

> `ET_CONFIG_FILE` 决定页面上「黑名单规则写在 …」这句提示显示哪个路径，也会被真正写进去。

### 非 root 运行

默认以 `root` 跑（要 `systemctl restart`、要读写 `/etc/easytier/`）。想降权的话：

```bash
# /etc/sudoers.d/easytier-admin
your-user ALL=(root) NOPASSWD: /usr/bin/systemctl is-active easytier, \
                               /usr/bin/systemctl show easytier, \
                               /usr/bin/systemctl restart easytier, \
                               /usr/bin/systemctl daemon-reload, \
                               /usr/local/bin/easytier-cli
```

unit 里改成 `User=your-user`，`app.py` 检测到非 root 会自动加 `sudo -n` 前缀。

---

## 反向代理示例

nginx（完整可复制版本见 [`easytier.example.com.conf`](easytier.example.com.conf)）：

```nginx
server {
    listen 443 ssl http2;
    server_name easytier.example.com;

    ssl_certificate     /etc/nginx/cert/cert.crt;
    ssl_certificate_key /etc/nginx/cert/private.key;

    location / {
        proxy_pass http://127.0.0.1:11800;
        proxy_http_version 1.1;
        proxy_set_header Host              $host;
        proxy_set_header X-Real-IP         $remote_addr;
        proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```

其他反代（Caddy / Apache / cloudflared）思路一样：把 443 转到 `127.0.0.1:11800`，
并透传 `Host`、`X-Forwarded-Proto`。

---

## 安全提示

1. **Basic Auth 的密码是明文过网的，必须走 HTTPS。** 没有证书就用 Let's Encrypt / 自签 + 内网信任，
   或者干脆只在内网 / Tailscale 里访问。
2. **不要把 11800 直接暴露到公网。** 它只监听 `127.0.0.1`，靠 nginx 的 443 对外。
   防火墙确认一下：`firewall-cmd --query-port=11800/tcp` 应该是 `no`。
3. **轮换密钥会把所有人踢下线。** `/api/rotate-secret` 会改 `network_secret` 并重启服务，
   所有设备都必须拿到新密钥才能重连。点之前先想好怎么把新密钥发给每一台设备。
4. **口令文件权限 600**，别 `chmod 644`，也别提交到 git（`.gitignore` 已忽略 `.htpasswd`）。
5. 管理页有「重启服务」「拉黑设备」这类**高权限操作**，口令别用弱密码，
   也别把 `https://user:pass@host/` 形式的带凭据 URL 贴到聊天工具 / 日志里。
6. 页面默认每 10 秒刷新一次并请求 `/api/status`、`/api/logs`，会在 journal 里留下访问日志，属正常现象。
7. 改账号密码时，`.htpasswd` 会被原子替换并自动备份成 `.htpasswd.bak-<时间戳>`，
   改坏了可以从备份恢复。

---

## 日常运维

```bash
systemctl status easytier-admin      # 管理页状态
systemctl restart easytier-admin     # 重启管理页
systemctl status easytier            # EasyTier 节点状态
journalctl -u easytier-admin -f      # 管理页日志
easytier-cli acl stats               # 查看 ACL 规则与命中计数
```

改配置前会自动备份，历史备份在：

```
<节点配置文件>.bak-<时间戳>
<systemd unit 文件>.bak-<时间戳>
<口令文件>.bak-<时间戳>
```

---

## 路由

| 方法 | 路径 | 说明 |
| --- | --- | --- |
| GET | `/` | 302 → `/admin` |
| GET | `/admin` | 状态页 HTML |
| GET | `/api/status` | JSON：服务状态、uptime、本节点信息、对端列表、黑名单 |
| GET | `/api/logs` | JSON：最近 100 行日志 |
| GET | `/api/network` | JSON：网络名 / 密钥 / 黑名单 |
| GET | `/api/account` | JSON：当前登录用户名（**不返回密码 / 哈希**） |
| GET | `/api/health` | JSON：探活 |
| POST | `/api/restart` | 重启服务并等待恢复 active |
| POST | `/api/block` | 拉黑对端（写 ACL + 重启） |
| POST | `/api/unblock` | 取消拉黑（改 ACL + 重启） |
| POST | `/api/rotate-secret` | 轮换 `network_secret`（改 unit + 重启） |
| POST | `/api/account` | 改登录账号：`{"username","current_password","new_password","confirm_password"}` |

除 `/api/health` 外所有路径都要 Basic Auth，未认证返回 `401` + `WWW-Authenticate`。

---

## 文件清单

| 路径 | 说明 |
| --- | --- |
| `app.py` | 单文件应用（纯标准库），监听 `127.0.0.1:11800` |
| `set-password.py` | 设置 / 轮换登录口令 |
| `easytier-admin.service` | systemd unit 模板 |
| `easytier.example.com.conf` | nginx vhost 模板 |
| `.htpasswd` | 登录口令（运行时生成，**不入库**） |
| `.blacklist.json` | 黑名单状态（运行时生成，**不入库**） |

---

## 许可

[MIT](LICENSE)
