#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
EasyTier 共享节点管理页
~~~~~~~~~~~~~~~~~~~~~~
单文件、纯 Python 标准库实现（http.server），只监听 127.0.0.1:11800，
对外由 nginx 反向代理到 https://easytier.example.com/admin 。

路由：
  GET  /                     -> 302 /admin
  GET  /admin                -> HTML 状态页（中英双语，客户端 i18n）
  GET  /api/status           -> JSON 状态（含 peers / network 黑名单）
  GET  /api/logs             -> JSON 最近日志
  GET  /api/health           -> JSON 健康检查
  GET  /api/network          -> JSON 网络名 / 密钥 / 黑名单
  POST /api/restart          -> 重启 easytier 服务
  POST /api/block            -> 拉黑一个对端（写 ACL + 重启）
  POST /api/unblock          -> 取消拉黑（改 ACL + 重启）
  POST /api/rotate-secret    -> 轮换 network_secret（改 systemd unit + 重启）

认证：HTTP Basic Auth，账号密码存于同目录 .htpasswd（权限 600）。

「踢人」实现说明（实测结论）：
  EasyTier 2.6.4 没有运行时的 kick / disconnect 子命令，ACL 是配置文件驱动、
  必须重启才生效。实测在配置文件里加一条 [acl.acl_v1.chains.rules]
  （chain_type = 1 入站、source_ips = 对端虚拟 IP/32、action = 2 Drop）后，
  easytier-cli acl stats 的 pkts 计数会增长、目标流量确实被丢弃（已用两个
  network namespace 实例做过对照实验：拉黑后 ping 100% 丢包，取消拉黑后恢复）。

  限制：ACL 只作用于「经过本节点」的流量。对端之间如果打成了 p2p 直连，
  它们的流量不经过本节点，拉黑无法阻断那部分直连流量；本节点自己承载的
  服务（以及必须经本节点转发/中继的流量）会被拦住。
"""

import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import subprocess
import sys
import time
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

# ----------------------------------------------------------------------------
# 配置（每一项都可以用环境变量覆盖，默认值见下）
# ----------------------------------------------------------------------------
def _env(name, default):
    """读环境变量；没设置或为空串就用默认值。"""
    value = os.environ.get(name)
    return default if value is None or value == "" else value


def _env_int(name, default):
    """读整数环境变量；值不合法时回退到默认值。"""
    try:
        return int(_env(name, default))
    except (TypeError, ValueError):
        return int(default)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
PASSWD_FILE = _env("ET_ADMIN_PASSWD_FILE", "/opt/easytier-admin/.htpasswd")

HOST = _env("ET_ADMIN_HOST", "127.0.0.1")
PORT = _env_int("ET_ADMIN_PORT", 11800)
REALM = _env("ET_ADMIN_REALM", "EasyTier Admin")

AUTH_USER = _env("ET_ADMIN_USER", "admin")

EASYTIER_UNIT = _env("ET_SERVICE_NAME", "easytier")
EASYTIER_UNIT_FILE = _env("ET_SYSTEMD_UNIT", "/etc/systemd/system/easytier.service")
EASYTIER_CLI = _env("ET_EASYTIER_CLI", "/usr/local/bin/easytier-cli")
CLI_RPC_PORTAL = _env("ET_RPC_PORTAL", "127.0.0.1:15888")

# ACL 配置文件：只承载 ACL 段，其余参数仍然来自 systemd unit 的命令行
ACL_CONFIG_FILE = _env("ET_CONFIG_FILE", "/etc/easytier/easytier.toml")
# 黑名单状态（保存主机名，便于页面展示）
BLACKLIST_STATE_FILE = _env(
    "ET_BLACKLIST_STATE_FILE", os.path.join(BASE_DIR, ".blacklist.json")
)

CLI_TIMEOUT = 20
LOG_LINES = 100

ACL_CHAIN_NAME = "block_list"

# EasyTier NatType 枚举完整定义，来源 easytier-proto/proto/common.proto（v2.6.4，共 10 个值）：
#   Unknown=0 OpenInternet=1 NoPAT=2 FullCone=3 Restricted=4 PortRestricted=5
#   Symmetric=6 SymUdpFirewall=7 SymmetricEasyInc=8 SymmetricEasyDec=9
# 注意不同接口给的形态不一样：`-o json node` 的 stun_info.udp_nat_type 是下标数字，
# 而 `easytier-cli peer` 的 nat_type 是枚举名（Rust Debug 名，proto 里的 NoPAT 会打成
# NoPat），所以两种形态都要能归一化，前端才能做中英对照。
UDP_NAT_TYPES = [
    "Unknown",
    "OpenInternet",
    "NoPAT",
    "FullCone",
    "Restricted",
    "PortRestricted",
    "Symmetric",
    "SymUdpFirewall",
    "SymmetricEasyInc",
    "SymmetricEasyDec",
]


def normalize_nat_type(value):
    """把 NAT 类型统一成 EasyTier 的枚举名（字符串）。

    入参可能是数字下标（stun_info.udp_nat_type）、枚举名（peer.nat_type，Rust Debug
    名）或者已经归一化过的字符串。认不出来的原样返回，交给前端显示。
    """
    if value is None or isinstance(value, bool):
        return "Unknown"
    if isinstance(value, int):
        return UDP_NAT_TYPES[value] if 0 <= value < len(UDP_NAT_TYPES) else "Unknown"
    text = str(value).strip()
    if not text:
        return "Unknown"
    key = re.sub(r"[^0-9A-Za-z]", "", text).lower()
    for name in UDP_NAT_TYPES:
        if name.lower() == key:
            return name
    return text

# EasyTier cost 取值 -> i18n key
COST_KEYS = {
    "Local": "cost_local",
    "p2p": "cost_p2p",
    "relay": "cost_relay",
}


# ----------------------------------------------------------------------------
# 基础工具
# ----------------------------------------------------------------------------
def _sudo_prefix():
    """非 root 运行时尝试用 sudo -n 提权（root 下不需要）。"""
    return ["sudo", "-n"] if os.geteuid() != 0 else []


def run_cmd(cmd, timeout=CLI_TIMEOUT, check=False):
    """执行命令，返回 (returncode, stdout, stderr)。绝不抛异常。"""
    try:
        p = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=timeout,
        )
        return (
            p.returncode,
            p.stdout.decode("utf-8", "replace"),
            p.stderr.decode("utf-8", "replace"),
        )
    except subprocess.TimeoutExpired:
        return 124, "", "command timed out after %ss" % timeout
    except FileNotFoundError as exc:
        return 127, "", "command not found: %s" % exc
    except Exception as exc:  # noqa: BLE001
        return 126, "", "unexpected error: %s" % exc


def u32_to_ipv4(value):
    """EasyTier 的 ip_list 用 u32 存 IPv4。"""
    try:
        n = int(value) & 0xFFFFFFFF
    except (TypeError, ValueError):
        return ""
    return "%d.%d.%d.%d" % ((n >> 24) & 0xFF, (n >> 16) & 0xFF, (n >> 8) & 0xFF, n & 0xFF)


def human_uptime(seconds):
    """把秒数格式化成 '3天 4小时 12分' 这类可读字符串（仅用于后端日志/JSON）。"""
    try:
        seconds = int(seconds)
    except (TypeError, ValueError):
        return "-"
    if seconds < 0:
        return "-"
    days, rem = divmod(seconds, 86400)
    hours, rem = divmod(rem, 3600)
    minutes, secs = divmod(rem, 60)
    if days:
        return "%d天 %d小时 %d分" % (days, hours, minutes)
    if hours:
        return "%d小时 %d分 %d秒" % (hours, minutes, secs)
    if minutes:
        return "%d分 %d秒" % (minutes, secs)
    return "%d秒" % secs


def human_bytes(value):
    """把字节数格式化成 B / kB / MB / GB（与 easytier-cli 的写法一致）。"""
    try:
        num = float(value)
    except (TypeError, ValueError):
        return "-"
    if num < 0:
        return "-"
    for unit in ("B", "kB", "MB", "GB", "TB"):
        if num < 1024.0 or unit == "TB":
            if unit == "B":
                return "%d B" % int(num)
            return "%.2f %s" % (num, unit)
        num /= 1024.0
    return "-"


def timestamp():
    return datetime.now().strftime("%Y%m%d-%H%M%S")


def backup_file(path):
    """给配置文件做带时间戳的备份，返回备份路径（失败返回空串）。"""
    if not os.path.exists(path):
        return ""
    dest = "%s.bak-%s" % (path, timestamp())
    rc, _, err = run_cmd(["cp", "-a", path, dest], timeout=15)
    if rc != 0:
        sys.stderr.write("备份失败 %s -> %s: %s\n" % (path, dest, err.strip()))
        return ""
    return dest


def valid_ipv4(text):
    """校验点分十进制 IPv4。"""
    if not text or not re.match(r"^\d{1,3}(\.\d{1,3}){3}$", text):
        return False
    return all(0 <= int(part) <= 255 for part in text.split("."))


# ----------------------------------------------------------------------------
# 认证
# ----------------------------------------------------------------------------
def load_stored_password():
    """读取 .htpasswd 里 admin 对应的密码/hash。文件不存在时返回 None。"""
    try:
        with open(PASSWD_FILE, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                user, sep, secret = line.partition(":")
                if sep and user.strip() == AUTH_USER:
                    return secret.strip()
    except OSError:
        return None
    return None


PBKDF2_PREFIX = "$pbkdf2sha256$"


def hash_password(password, iterations=260000):
    """生成 .htpasswd 里存的口令散列：$pbkdf2sha256$<轮数>$<salt>$<hash>。"""
    salt = os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return "%s%d$%s$%s" % (
        PBKDF2_PREFIX,
        iterations,
        base64.b64encode(salt).decode("ascii"),
        base64.b64encode(digest).decode("ascii"),
    )


def password_matches(password, stored):
    """校验口令。支持 PBKDF2 散列、crypt($6$ 等) 散列与明文兜底。"""
    if not stored:
        return False

    if stored.startswith(PBKDF2_PREFIX):
        try:
            parts = stored.split("$")
            if len(parts) != 5 or parts[1] != "pbkdf2sha256":
                return False
            iterations, salt_b64, hash_b64 = parts[2], parts[3], parts[4]
            salt = base64.b64decode(salt_b64)
            expected = base64.b64decode(hash_b64)
            actual = hashlib.pbkdf2_hmac(
                "sha256", password.encode("utf-8"), salt, int(iterations)
            )
        except (ValueError, TypeError):
            return False
        return hmac.compare_digest(actual, expected)

    if stored.startswith("$"):
        # $6$ / $5$ / $1$ 开头的 crypt hash（Python 3.13+ 已移除 crypt 模块）
        try:
            import crypt
        except ImportError:
            return False
        try:
            return hmac.compare_digest(crypt.crypt(password, stored), stored)
        except Exception:  # noqa: BLE001
            return False

    # 明文兜底（仅当 .htpasswd 里直接写了明文）
    return hmac.compare_digest(password, stored)


WEAK_PASSWORDS = {
    "admin", "password", "123456", "admin123", "administrator", "root", "toor",
    "passw0rd", "p@ssw0rd", "qwerty", "abc123", "111111", "000000", "iloveyou",
    "letmein", "welcome", "monkey", "dragon", "sunshine", "princess", "football",
    "baseball", "master", "test", "guest", "changeme", "default", "secret",
    "password1", "password123", "adminadmin", "12345678", "123456789", "1234567890",
    "easytier", "my-network", "my-vpn-password",
}

MIN_PASSWORD_LEN = 12


def load_stored_account():
    """读取 .htpasswd 里的 (用户名, 存储值)。文件不存在返回 (None, None)。"""
    try:
        with open(PASSWD_FILE, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                user, sep, secret = line.partition(":")
                if sep and user.strip():
                    return user.strip(), secret.strip()
    except OSError:
        return None, None
    return None, None


def validate_new_password(username, new_password, confirm_password):
    """新口令强度校验，返回错误信息（通过则返回 None）。"""
    if new_password != confirm_password:
        return "两次输入的新密码不一致"
    if not new_password:
        return "新密码不能为空"
    if len(new_password) < MIN_PASSWORD_LEN:
        return "新密码至少 %d 位（当前 %d 位）" % (MIN_PASSWORD_LEN, len(new_password))
    if username and new_password == username:
        return "新密码不能和用户名相同"
    if new_password.strip().lower() in WEAK_PASSWORDS:
        return "新密码太弱，请换一个"
    if new_password.isdigit():
        return "新密码不能是纯数字"
    return None


def write_stored_account(username, stored):
    """把 用户名:哈希 原子地写回 .htpasswd（权限 600）。"""
    tmp = PASSWD_FILE + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, ("%s:%s\n" % (username, stored)).encode("utf-8"))
    finally:
        os.close(fd)
    os.chmod(tmp, 0o600)
    os.replace(tmp, PASSWD_FILE)
    os.chmod(PASSWD_FILE, 0o600)


def change_account(current_username, current_password, new_username, new_password, confirm_password):
    """校验当前口令 -> 校验新口令强度 -> 重写 .htpasswd。"""
    stored_user, stored_secret = load_stored_account()
    if not stored_user:
        return 500, {"ok": False, "error": "找不到 %s，无法修改" % PASSWD_FILE}

    if not current_password or not password_matches(current_password, stored_secret):
        return 403, {"ok": False, "error": "当前密码不正确"}

    if not new_username:
        return 400, {"ok": False, "error": "用户名不能为空"}
    if ":" in new_username or "\n" in new_username:
        return 400, {"ok": False, "error": "用户名不能包含冒号或换行"}

    problem = validate_new_password(new_username, new_password, confirm_password)
    if problem:
        return 400, {"ok": False, "error": problem}

    # 跟当前口令一样就没什么意义，直接拒绝
    if password_matches(new_password, stored_secret) and new_username == stored_user:
        return 400, {"ok": False, "error": "新密码不能和当前密码相同"}

    new_stored = hash_password(new_password)
    backup_file(PASSWD_FILE)
    write_stored_account(new_username, new_stored)
    return 200, {
        "ok": True,
        "username": new_username,
        "message": "已保存，立即生效（无需重启服务）。请用新用户名/新密码重新登录。",
    }


def extract_basic_auth(header):
    """从 Authorization 头里解出 (user, password)，失败返回 (None, None)。"""
    if not header or not header.startswith("Basic "):
        return None, None
    try:
        raw = base64.b64decode(header[6:].strip()).decode("utf-8", "replace")
    except Exception:  # noqa: BLE001
        return None, None
    user, sep, password = raw.partition(":")
    if not sep:
        return None, None
    return user, password


# ----------------------------------------------------------------------------
# EasyTier 状态采集
# ----------------------------------------------------------------------------
def cli_json(subcommand):
    """调用 easytier-cli 并解析 JSON。注意 -o json 是全局参数，必须放在子命令前。"""
    cmd = _sudo_prefix() + [
        EASYTIER_CLI,
        "--rpc-portal",
        CLI_RPC_PORTAL,
        "-o",
        "json",
        subcommand,
    ]
    rc, out, err = run_cmd(cmd)
    if rc != 0:
        return None, (err or out).strip() or "easytier-cli 返回码 %s" % rc
    try:
        return json.loads(out), None
    except ValueError as exc:
        return None, "easytier-cli 输出不是合法 JSON: %s" % exc


def service_state():
    """返回 (active_bool, active_text)。"""
    rc, out, err = run_cmd(["systemctl", "is-active", EASYTIER_UNIT], timeout=10)
    text = (out or "").strip() or (err or "").strip()
    return rc == 0 and text == "active", text or "unknown"


def service_uptime_seconds():
    """用 ExecMainStartTimestampMonotonic + /proc/uptime 算服务已运行秒数。"""
    rc, out, _ = run_cmd(
        ["systemctl", "show", "-p", "ExecMainStartTimestampMonotonic", "--value", EASYTIER_UNIT],
        timeout=10,
    )
    mono = None
    if rc == 0:
        try:
            mono = int((out or "").strip())
        except ValueError:
            mono = None
    if not mono:
        return None
    try:
        with open("/proc/uptime", "r", encoding="ascii") as fh:
            host_uptime = float(fh.read().split()[0])
    except (OSError, ValueError, IndexError):
        return None
    return max(0.0, host_uptime - mono / 1_000_000.0)


def service_restarts():
    rc, out, _ = run_cmd(
        ["systemctl", "show", "-p", "NRestarts", "--value", EASYTIER_UNIT], timeout=10
    )
    if rc != 0:
        return None
    try:
        return int((out or "").strip())
    except ValueError:
        return None


def service_pid():
    rc, out, _ = run_cmd(
        ["systemctl", "show", "-p", "MainPID", "--value", EASYTIER_UNIT], timeout=10
    )
    if rc != 0:
        return None
    try:
        return int((out or "").strip()) or None
    except ValueError:
        return None


def collect_node_info(node, peers):
    """把 easytier-cli node 的原始 JSON 整理成页面上要展示的字段。"""
    stun = node.get("stun_info") or {}
    ip_list = node.get("ip_list") or {}

    public_ipv4 = ""
    for addr in stun.get("public_ip") or []:
        if addr and "." in addr:
            public_ipv4 = addr
            break
    if not public_ipv4:
        public_ipv4 = u32_to_ipv4((ip_list.get("public_ipv4") or {}).get("addr"))

    public_ipv6 = ""
    for addr in stun.get("public_ip") or []:
        if addr and ":" in addr:
            public_ipv6 = addr
            break

    # stun_info 里给的是下标数字，先归一化成枚举名，前端再按语言翻译
    udp_nat_type = normalize_nat_type(stun.get("udp_nat_type"))
    # 优先用 peer 列表里自己的 nat_type 字符串（和 CLI 表格一致）
    nat_text = None
    for peer in peers or []:
        if str(peer.get("id")) == str(node.get("peer_id")):
            nat_text = peer.get("nat_type")
            break
    if not nat_text:
        nat_text = udp_nat_type

    interface_ipv4 = []
    for item in ip_list.get("interface_ipv4s") or []:
        ip = u32_to_ipv4(item.get("addr"))
        if ip and ip not in interface_ipv4:
            interface_ipv4.append(ip)

    listeners = node.get("listeners") or []

    return {
        "virtual_ipv4": node.get("ipv4_addr") or "",
        "hostname": node.get("hostname") or "",
        "peer_id": node.get("peer_id"),
        "instance_id": node.get("inst_id") or "",
        "public_ipv4": public_ipv4,
        "public_ipv6": public_ipv6,
        "udp_nat_type": udp_nat_type,
        "nat_type_text": nat_text,
        "tcp_nat_type": stun.get("tcp_nat_type"),
        "interface_ipv4": interface_ipv4,
        "listeners": listeners,
        "version": node.get("version") or "",
        "network_name": _extract_config_value(node.get("config"), "network_name"),
        "network_secret": _extract_config_value(node.get("config"), "network_secret"),
        "private_mode": _extract_config_value(node.get("config"), "private_mode"),
    }


def _extract_config_value(config_text, key):
    """从 easytier-cli node 返回的 TOML 风格 config 字符串里抠一个值。"""
    if not config_text:
        return ""
    match = re.search(r'^\s*%s\s*=\s*(.+?)\s*$' % re.escape(key), config_text, re.M)
    if not match:
        return ""
    return match.group(1).strip().strip('"')


def collect_status():
    """采集 /api/status 的完整数据。"""
    active, active_text = service_state()
    node_raw, node_err = cli_json("node")
    peers_raw, peers_err = cli_json("peer")

    peers = []
    for peer in peers_raw or []:
        peers.append(
            {
                "ipv4": peer.get("ipv4") or "",
                "cidr": peer.get("cidr") or "",
                "hostname": peer.get("hostname") or "",
                "cost": peer.get("cost") or "",
                "lat": peer.get("lat_ms") or "",
                "loss": peer.get("loss_rate") or "",
                "rx": peer.get("rx_bytes") or "",
                "tx": peer.get("tx_bytes") or "",
                "rx_bytes": peer.get("rx_bytes") or "",
                "tx_bytes": peer.get("tx_bytes") or "",
                "tunnel": peer.get("tunnel_proto") or "",
                "nat": peer.get("nat_type") or "",
                "id": peer.get("id") or "",
                "version": peer.get("version") or "",
            }
        )

    node = collect_node_info(node_raw, peers_raw) if node_raw else {}

    if not node.get("version"):
        rc, out, _ = run_cmd([EASYTIER_CLI, "--version"], timeout=10)
        if rc == 0:
            node["version"] = (out or "").strip()

    uptime = service_uptime_seconds()
    network = collect_network_info(node)

    return {
        "ok": True,
        "time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "service_active": bool(active),
        "service_state": active_text,
        "uptime_seconds": round(uptime, 1) if uptime is not None else None,
        "uptime": human_uptime(uptime) if uptime is not None else "-",
        "restarts": service_restarts(),
        "pid": service_pid(),
        "version": node.get("version") or "",
        "node": node,
        "peers": peers,
        "peer_count": len(peers),
        "network": network,
        "errors": {
            "node": node_err,
            "peer": peers_err,
        },
    }


def collect_logs(lines=LOG_LINES):
    rc, out, err = run_cmd(
        ["journalctl", "-u", EASYTIER_UNIT, "-n", str(lines), "--no-pager", "-o", "short"],
        timeout=20,
    )
    if rc != 0:
        return {"ok": False, "error": (err or out).strip(), "lines": []}
    return {"ok": True, "lines": (out or "").rstrip("\n").split("\n") if out.strip() else []}


# ----------------------------------------------------------------------------
# 网络名 / 密钥 / 黑名单
# ----------------------------------------------------------------------------
def read_unit_file():
    try:
        with open(EASYTIER_UNIT_FILE, "r", encoding="utf-8") as fh:
            return fh.read()
    except OSError:
        return ""


def unit_network_secret():
    """从 systemd unit 的 ExecStart 里抠出 --network-secret 的值。"""
    text = read_unit_file()
    match = re.search(r"--network-secret[=\s]+(\S+)", text)
    return match.group(1) if match else ""


def unit_network_name():
    text = read_unit_file()
    match = re.search(r"--network-name[=\s]+(\S+)", text)
    return match.group(1) if match else ""


def read_blacklist_state():
    """读取黑名单状态（{ip: {hostname, blocked_at}}）。"""
    try:
        with open(BLACKLIST_STATE_FILE, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        if isinstance(data, dict):
            return data
    except (OSError, ValueError):
        pass
    return {}


def write_blacklist_state(state):
    tmp = BLACKLIST_STATE_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(state, fh, ensure_ascii=False, indent=2, sort_keys=True)
    os.replace(tmp, BLACKLIST_STATE_FILE)


def acl_blocked_ips():
    """从 ACL 配置文件里解析出当前被拉黑的源 IP 列表。"""
    try:
        with open(ACL_CONFIG_FILE, "r", encoding="utf-8") as fh:
            text = fh.read()
    except OSError:
        return []
    ips = []
    for match in re.finditer(r"source_ips\s*=\s*\[(.*?)\]", text, re.S):
        for item in re.findall(r'"([^"]+)"', match.group(1)):
            ip = item.split("/")[0].strip()
            if valid_ipv4(ip) and ip not in ips:
                ips.append(ip)
    return ips


def render_acl_config(ips):
    """生成 ACL 配置文件内容（只包含 ACL 段，其余参数来自 unit 命令行）。"""
    lines = [
        "# EasyTier ACL 配置（由 easytier-admin 管理页自动生成）",
        "# 拉黑 = 给对端虚拟 IP 加一条入站拒绝规则；修改后需要重启 easytier 才生效。",
        "# 注意：只影响经过本节点的流量，打成 p2p 直连的对端不受影响。",
        "",
        "[[acl.acl_v1.chains]]",
        'name = "%s"' % ACL_CHAIN_NAME,
        "chain_type = 1",
        'description = "Blocked peers (managed by easytier-admin)"',
        "enabled = true",
        "default_action = 1",
        "",
    ]
    for ip in ips:
        safe = re.sub(r"[^0-9.]", "", ip)
        lines += [
            "[[acl.acl_v1.chains.rules]]",
            'name = "block_%s"' % safe.replace(".", "_"),
            'description = "Blocked peer %s"' % ip,
            "priority = 1000",
            "action = 2",
            'source_ips = ["%s/32"]' % ip,
            "protocol = 5",
            "enabled = true",
            "",
        ]
    return "\n".join(lines)


def write_acl_config(ips):
    """写 ACL 配置文件；首次写入时先备份已有文件。"""
    os.makedirs(os.path.dirname(ACL_CONFIG_FILE), exist_ok=True)
    backup_file(ACL_CONFIG_FILE)
    tmp = ACL_CONFIG_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(render_acl_config(ips))
    os.chmod(tmp, 0o644)
    os.replace(tmp, ACL_CONFIG_FILE)
    return ACL_CONFIG_FILE


def ensure_unit_uses_acl_config():
    """确保 unit 的 ExecStart 带上了 -c ACL_CONFIG_FILE。返回 (changed, message)。"""
    text = read_unit_file()
    if not text:
        return False, "找不到 %s" % EASYTIER_UNIT_FILE
    if re.search(r"(^|\s)(-c|--config-file)\s+%s(\s|$)" % re.escape(ACL_CONFIG_FILE), text):
        return False, ""

    new_text, count = re.subn(
        r"^(ExecStart=\S+)",
        r"\1 -c %s" % ACL_CONFIG_FILE,
        text,
        count=1,
        flags=re.M,
    )
    if count != 1:
        return False, "unit 里找不到 ExecStart 行"

    backup_file(EASYTIER_UNIT_FILE)
    tmp = EASYTIER_UNIT_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(new_text)
    os.chmod(tmp, 0o644)
    os.replace(tmp, EASYTIER_UNIT_FILE)
    return True, ""


def restart_easyTier_and_wait(timeout=40):
    """daemon-reload + restart easytier，并等待回到 active。"""
    run_cmd(["systemctl", "daemon-reload"], timeout=30)
    rc, out, err = run_cmd(["systemctl", "restart", EASYTIER_UNIT], timeout=60)
    result = {
        "returncode": rc,
        "stdout": (out or "").strip(),
        "stderr": (err or "").strip(),
    }
    if rc != 0:
        result["active"] = False
        return result

    deadline = time.time() + timeout
    active = False
    while time.time() < deadline:
        active, _ = service_state()
        if active:
            break
        time.sleep(1)
    result["active"] = active
    return result


def collect_network_info(node=None):
    """汇总页面要展示的网络信息：网络名、密钥、黑名单、配置文件状态。"""
    if node is None:
        node_raw, _ = cli_json("node")
        node = collect_node_info(node_raw, []) if node_raw else {}

    ips = acl_blocked_ips()
    state = read_blacklist_state()
    blacklist = []
    for ip in ips:
        info = state.get(ip) or {}
        blacklist.append(
            {
                "ip": ip,
                "hostname": info.get("hostname") or "",
                "blocked_at": info.get("blocked_at") or "",
            }
        )

    secret = node.get("network_secret") or unit_network_secret()
    return {
        "network_name": node.get("network_name") or unit_network_name(),
        "network_secret": secret,
        "secret_source": "node_config" if node.get("network_secret") else "systemd_unit",
        "acl_supported": True,
        "acl_config_file": ACL_CONFIG_FILE,
        "unit_file": EASYTIER_UNIT_FILE,
        "unit_has_config_file": bool(
            re.search(
                r"(^|\s)(-c|--config-file)\s+%s(\s|$)" % re.escape(ACL_CONFIG_FILE),
                read_unit_file(),
            )
        ),
        "blacklist": blacklist,
        "blacklist_count": len(blacklist),
    }


# ----------------------------------------------------------------------------
# 动作：重启 / 拉黑 / 取消拉黑 / 轮换密钥
# ----------------------------------------------------------------------------
def do_restart():
    """重启 easytier 并等待它重新 active。"""
    result = restart_easyTier_and_wait()
    result["ok"] = bool(result.get("active"))
    return result


def do_block_peer(ip, hostname=""):
    """拉黑一个对端虚拟 IP：写入 ACL 规则并重启 easytier。"""
    if not valid_ipv4(ip):
        return {"ok": False, "error": "无效的 IPv4 地址：%r" % ip}

    node_raw, _ = cli_json("node")
    node = collect_node_info(node_raw, []) if node_raw else {}
    if node.get("virtual_ipv4") and node["virtual_ipv4"] == ip:
        return {"ok": False, "error": "不能拉黑本机自己的虚拟 IP"}

    ips = acl_blocked_ips()
    if ip in ips:
        return {"ok": True, "changed": False, "message": "已在黑名单中", "ip": ip}

    ips.append(ip)
    try:
        write_acl_config(ips)
    except OSError as exc:
        return {"ok": False, "error": "写入 ACL 配置失败：%s" % exc}

    changed, err = ensure_unit_uses_acl_config()
    if err:
        return {"ok": False, "error": err}

    state = read_blacklist_state()
    state[ip] = {"hostname": hostname or "", "blocked_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S")}
    write_blacklist_state(state)

    restart = restart_easyTier_and_wait()
    return {
        "ok": bool(restart.get("active")),
        "changed": True,
        "ip": ip,
        "hostname": hostname or "",
        "restart": restart,
        "blacklist": collect_network_info(node)["blacklist"],
    }


def do_unblock_peer(ip):
    """取消拉黑：从 ACL 配置里删掉对应规则并重启 easytier。"""
    if not valid_ipv4(ip):
        return {"ok": False, "error": "无效的 IPv4 地址：%r" % ip}

    ips = acl_blocked_ips()
    if ip not in ips:
        return {"ok": True, "changed": False, "message": "该 IP 不在黑名单中", "ip": ip}

    ips = [item for item in ips if item != ip]
    try:
        write_acl_config(ips)
    except OSError as exc:
        return {"ok": False, "error": "写入 ACL 配置失败：%s" % exc}

    state = read_blacklist_state()
    state.pop(ip, None)
    write_blacklist_state(state)

    restart = restart_easyTier_and_wait()
    return {
        "ok": bool(restart.get("active")),
        "changed": True,
        "ip": ip,
        "restart": restart,
        "blacklist": collect_network_info()["blacklist"],
    }


def do_rotate_secret():
    """轮换 network_secret：改 systemd unit -> daemon-reload -> 重启。"""
    text = read_unit_file()
    if not text:
        return {"ok": False, "error": "找不到 %s" % EASYTIER_UNIT_FILE}

    old_secret = unit_network_secret()
    new_secret = secrets.token_urlsafe(16).replace("-", "x").replace("_", "y")
    if len(new_secret) < 16:
        new_secret = (new_secret + secrets.token_hex(8))[:22]

    if re.search(r"--network-secret[=\s]+\S+", text):
        new_text = re.sub(r"--network-secret[=\s]+\S+", "--network-secret %s" % new_secret, text, count=1)
    elif re.search(r"^ExecStart=", text, re.M):
        new_text = re.sub(
            r"^(ExecStart=\S+)",
            r"\1 --network-secret %s" % new_secret,
            text,
            count=1,
            flags=re.M,
        )
    else:
        return {"ok": False, "error": "unit 里找不到 ExecStart 行"}

    backup_file(EASYTIER_UNIT_FILE)
    try:
        tmp = EASYTIER_UNIT_FILE + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            fh.write(new_text)
        os.chmod(tmp, 0o644)
        os.replace(tmp, EASYTIER_UNIT_FILE)
    except OSError as exc:
        return {"ok": False, "error": "写入 unit 失败：%s" % exc}

    restart = restart_easyTier_and_wait()
    return {
        "ok": bool(restart.get("active")),
        "changed": True,
        "old_secret": old_secret,
        "new_secret": new_secret,
        "restart": restart,
        "need_redistribute": True,
    }


# ----------------------------------------------------------------------------
# HTML 页面（中英双语，客户端 i18n）
# ----------------------------------------------------------------------------
PAGE_HTML = r"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>EasyTier 共享节点管理</title>
<style>
:root {
  --bg: #0f1420;
  --panel: #171e2e;
  --panel-2: #1d2638;
  --line: #2a3550;
  --text: #e6ecf7;
  --muted: #8b98b3;
  --accent: #4f9cf9;
  --ok: #2ecc8f;
  --bad: #ff5c72;
  --warn: #ffb84d;
}
* { box-sizing: border-box; }
body {
  margin: 0; padding: 24px 16px 48px;
  background: var(--bg); color: var(--text);
  font: 14px/1.6 -apple-system, "Segoe UI", "PingFang SC", "Microsoft YaHei", Roboto, sans-serif;
}
.wrap { max-width: 1180px; margin: 0 auto; }
header.top {
  display: flex; flex-wrap: wrap; gap: 16px; align-items: center;
  justify-content: space-between; margin-bottom: 20px;
}
h1 { font-size: 20px; margin: 0; font-weight: 650; letter-spacing: .3px; }
h1 .sub { color: var(--muted); font-size: 13px; font-weight: 400; margin-left: 10px; }
.badges { display: flex; flex-wrap: wrap; gap: 10px; align-items: center; }
.badge {
  display: inline-flex; align-items: center; gap: 7px;
  padding: 6px 12px; border-radius: 999px; font-size: 13px;
  background: var(--panel-2); border: 1px solid var(--line); white-space: nowrap;
}
.dot { width: 9px; height: 9px; border-radius: 50%; background: var(--muted); }
.dot.ok { background: var(--ok); box-shadow: 0 0 8px var(--ok); }
.dot.bad { background: var(--bad); box-shadow: 0 0 8px var(--bad); }
.badge.ok { border-color: rgba(46,204,143,.5); color: #7df0bd; }
.badge.bad { border-color: rgba(255,92,114,.5); color: #ff97a5; }
.actions { display: flex; gap: 10px; flex-wrap: wrap; align-items: center; }
button {
  font: inherit; cursor: pointer; padding: 8px 16px; border-radius: 9px;
  background: var(--panel-2); color: var(--text); border: 1px solid var(--line);
  transition: background .15s, border-color .15s, transform .05s;
}
button:hover { background: #243049; border-color: #3a4a6d; }
button:active { transform: translateY(1px); }
button.primary { background: #2563c4; border-color: #2f74d8; color: #fff; }
button.primary:hover { background: #2d6fd6; }
button.danger { background: #4a1d27; border-color: #7a2c3b; color: #ffb3bd; }
button.danger:hover { background: #5a2330; }
button.small { padding: 4px 10px; font-size: 12.5px; border-radius: 7px; }
button:disabled { opacity: .5; cursor: not-allowed; }
select.lang {
  font: inherit; padding: 7px 10px; border-radius: 9px; cursor: pointer;
  background: var(--panel-2); color: var(--text); border: 1px solid var(--line);
}
section.panel {
  background: var(--panel); border: 1px solid var(--line); border-radius: 14px;
  padding: 18px 20px; margin-bottom: 18px;
}
section.panel > h2 {
  font-size: 14px; margin: 0 0 14px; color: var(--muted);
  text-transform: uppercase; letter-spacing: .8px; font-weight: 600;
}
table { width: 100%; border-collapse: collapse; }
table.kv th, table.kv td { padding: 9px 10px; text-align: left; vertical-align: top; }
table.kv th { width: 190px; color: var(--muted); font-weight: 500; border-right: 1px solid var(--line); }
table.kv tr + tr th, table.kv tr + tr td { border-top: 1px solid var(--line); }
table.peers th, table.peers td { padding: 9px 10px; text-align: left; white-space: nowrap; }
table.peers thead th {
  color: var(--muted); font-weight: 600; font-size: 12.5px;
  border-bottom: 1px solid var(--line); text-transform: uppercase; letter-spacing: .5px;
}
table.peers tbody tr:hover { background: var(--panel-2); }
table.peers tbody tr + tr td { border-top: 1px solid var(--line); }
.mono { font-family: ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace; font-size: 12.5px; }
.self { color: #7df0bd; }
.tag {
  display: inline-block; padding: 1px 7px; border-radius: 6px; font-size: 11.5px;
  background: #243049; border: 1px solid var(--line); color: var(--muted);
}
.tag.blocked { background: #4a1d27; border-color: #7a2c3b; color: #ffb3bd; }
.scroll { max-height: 130px; overflow: auto; border: 1px solid var(--line); border-radius: 8px; padding: 6px 8px; }
.chips { line-height: 2.2; }
.tag.mono { font-family: ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace; font-size: 11.5px; }
details.logs summary {
  cursor: pointer; color: var(--muted); font-size: 13px; user-select: none;
  text-transform: uppercase; letter-spacing: .8px; font-weight: 600;
}
details.logs[open] summary { margin-bottom: 12px; }
pre.log {
  margin: 0; max-height: 320px; overflow: auto; padding: 12px 14px;
  background: #0b101a; border: 1px solid var(--line); border-radius: 10px;
  font-family: ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace;
  font-size: 12px; line-height: 1.55; color: #a9b8d4; white-space: pre-wrap; word-break: break-all;
}
footer { color: var(--muted); font-size: 12px; text-align: center; margin-top: 22px; }
.alert {
  background: #3a2418; border: 1px solid #7a4a1d; color: #ffc98a;
  padding: 10px 14px; border-radius: 10px; margin-bottom: 16px; font-size: 13px;
}
.alert.err { background: #3a1a20; border-color: #7a2c3b; color: #ffb3bd; }
.alert.ok { background: #14301f; border-color: #2c6b47; color: #8ff0c0; }
.empty { color: var(--muted); padding: 8px 0; }
.warn-banner {
  background: #3a2418; border: 1px solid #b06a1d; border-left: 4px solid var(--warn);
  color: #ffd9a3; padding: 10px 14px; border-radius: 10px; margin: 0 0 14px; font-size: 13px;
}
.warn-banner b { color: #ffe9c9; }
.nat-cell { white-space: nowrap; }
.nat-raw {
  color: var(--muted); font-size: 11.5px;
  font-family: ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace;
}
details.nat-help {
  margin: 14px 0 0; padding: 10px 14px; border-radius: 10px;
  background: var(--panel-2); border: 1px solid var(--line);
}
details.nat-help summary {
  cursor: pointer; color: var(--accent); font-size: 13px; user-select: none;
  font-weight: 600; letter-spacing: .3px;
}
details.nat-help[open] summary { margin-bottom: 10px; }
.nat-help-body { font-size: 13px; }
.nat-help-body h3 {
  font-size: 13px; margin: 16px 0 6px; color: var(--accent);
  font-weight: 600; letter-spacing: .3px;
}
.nat-help-body p { margin: 6px 0; color: #c3cde0; }
.nat-help-body ul { margin: 6px 0; padding-left: 20px; color: #c3cde0; }
.nat-help-body li { margin: 4px 0; }
table.nat-table {
  border: 1px solid var(--line); border-radius: 10px; overflow: hidden;
}
table.nat-table th, table.nat-table td {
  padding: 7px 10px; text-align: left; vertical-align: top; font-size: 12.5px;
}
table.nat-table thead th {
  background: #0b101a; color: var(--muted); font-weight: 600;
  border-bottom: 1px solid var(--line); white-space: nowrap;
}
table.nat-table tbody tr + tr td { border-top: 1px solid var(--line); }
table.nat-table td.raw { white-space: nowrap; }
table.nat-table td.inbound { white-space: nowrap; font-weight: 600; }
.nat-zh { color: var(--text); }
.nat-yes { color: #7df0bd; }
.nat-maybe { color: #ffd9a3; }
.nat-no { color: #ff97a5; }
.nat-unk { color: var(--muted); }
form.acct { display: grid; gap: 10px; max-width: 520px; }
form.acct label { color: var(--muted); font-size: 12.5px; }
form.acct input {
  font: inherit; padding: 8px 10px; border-radius: 9px; width: 100%;
  background: #0b101a; color: var(--text); border: 1px solid var(--line);
}
form.acct input:focus { outline: none; border-color: var(--accent); }
.form-status { font-size: 12.5px; min-height: 18px; }
.form-status.ok { color: #7df0bd; }
.form-status.err { color: #ff97a5; }
.hint { color: var(--muted); font-size: 12.5px; margin: 6px 0 0; }
.secret-row { display: flex; flex-wrap: wrap; gap: 10px; align-items: center; }
.secret-val {
  font-family: ui-monospace, "SFMono-Regular", Menlo, Consolas, monospace;
  background: #0b101a; border: 1px solid var(--line); border-radius: 8px;
  padding: 6px 10px; min-width: 190px; word-break: break-all;
}
@media (max-width: 720px) {
  table.kv th { width: 120px; }
  body { padding: 16px 10px 40px; }
}
</style>
</head>
<body>
<div class="wrap">
  <header class="top">
    <h1><span data-i18n="title">EasyTier 共享节点管理</span><span class="sub">easytier-node</span></h1>
    <div class="badges">
      <span class="badge" id="svc"><span class="dot" id="svc-dot"></span><span id="svc-text">检测中…</span></span>
      <span class="badge"><span data-i18n="badge_version">版本</span> <b id="ver" class="mono">-</b></span>
      <span class="badge"><span data-i18n="badge_uptime">运行</span> <b id="uptime">-</b></span>
      <span class="badge"><span data-i18n="badge_peers">对端</span> <b id="pcount">-</b></span>
    </div>
    <div class="actions">
      <select class="lang" id="lang-select" title="Language / 语言">
        <option value="zh">中文</option>
        <option value="en">English</option>
      </select>
      <button id="btn-refresh" data-i18n="btn_refresh">刷新</button>
      <button id="btn-restart" class="danger" data-i18n="btn_restart">重启服务</button>
    </div>
  </header>

  <div id="alert" class="alert" style="display:none"></div>

  <section class="panel">
    <h2 data-i18n="panel_node">本节点信息</h2>
    <table class="kv" id="node-table"><tbody><tr><td class="empty" colspan="2">加载中…</td></tr></tbody></table>
  </section>

  <section class="panel">
    <h2 data-i18n="panel_peers">对端列表</h2>
    <div class="warn-banner">
      <b data-i18n="warn_acl_title">注意：拉黑不等于完全踢出</b>
      <span data-i18n="warn_acl_body">ACL 只拦截「经过本节点」的流量。如果两台设备之间已经打成 p2p 直连，它们的直连流量不经过本节点，拉黑无法阻断。本节点自身承载的流量、以及必须经本节点中继的流量会被拦住。拉黑后建议同时轮换密钥，才能真正把所有设备踢下线。</span>
    </div>
    <div style="overflow:auto">
      <table class="peers" id="peer-table">
        <thead><tr>
          <th data-i18n="col_hostname">主机名</th>
          <th data-i18n="col_ipv4">虚拟 IP</th>
          <th data-i18n="col_cost">Cost</th>
          <th data-i18n="col_lat">延迟(ms)</th>
          <th data-i18n="col_loss">丢包</th>
          <th data-i18n="col_rx">接收</th>
          <th data-i18n="col_tx">发送</th>
          <th data-i18n="col_tunnel">隧道</th>
          <th data-i18n="col_nat">NAT</th>
          <th data-i18n="col_version">版本</th>
          <th data-i18n="col_peerid">Peer ID</th>
          <th data-i18n="col_actions">操作</th>
        </tr></thead>
        <tbody><tr><td class="empty" colspan="12">加载中…</td></tr></tbody>
      </table>
    </div>

    <details class="nat-help" id="nat-help-box">
      <summary data-i18n="nat_help_title">NAT 类型说明（点开看区别）</summary>
      <div class="nat-help-body">
        <p data-i18n="nat_help_intro">NAT（网络地址转换）让内网机器能上网，代价是「出站容易、入站难」：内网主动发出去的包会被路由器记下一条映射，外部主动发进来的包没有对应映射，直接被丢掉。EasyTier 能不能打洞直连，取决于两端 NAT 的类型。</p>

        <h3 data-i18n="nat_help_what_title">NAT 是什么，为什么影响联机</h3>
        <p data-i18n="nat_help_what">家用宽带、手机热点、云服务器安全组背后几乎都有 NAT。两台设备想直接通信，必须让「对方发过来的包」能找到自己：要么有公网 IP，要么路由器愿意为这次连接临时开一个洞（打洞 / hole punching）。NAT 越「对称」，洞越难开。</p>

        <h3 data-i18n="nat_help_table_title">NAT 类型一览</h3>
        <div style="overflow:auto">
          <table class="nat-table">
            <thead><tr>
              <th data-i18n="nat_help_col_type">类型</th>
              <th data-i18n="nat_help_col_inbound">别人能主动连你吗</th>
              <th data-i18n="nat_help_col_note">说明</th>
            </tr></thead>
            <tbody>
              <tr>
                <td class="raw"><span class="mono">Unknown</span><br><span class="nat-zh" data-i18n="nat_type_unknown" data-nat-dup="1">未知</span></td>
                <td class="inbound nat-unk" data-i18n="nat_in_unknown">不确定</td>
                <td data-i18n="nat_note_unknown">探测不到 NAT 信息：可用的 STUN 服务器不足 2 个，或 UDP 被防火墙拦了。此时无法判断能否打洞，通常只能走中继。</td>
              </tr>
              <tr>
                <td class="raw"><span class="mono">OpenInternet</span><br><span class="nat-zh" data-i18n="nat_type_openinternet" data-nat-dup="1">公网直连</span></td>
                <td class="inbound nat-yes" data-i18n="nat_in_openinternet">能</td>
                <td data-i18n="nat_note_openinternet">有独立公网 IP，没有 NAT。谁都能直接连进来，打洞必然成功。</td>
              </tr>
              <tr>
                <td class="raw"><span class="mono">NoPAT</span><br><span class="nat-zh" data-i18n="nat_type_nopat" data-nat-dup="1">无端口转换</span></td>
                <td class="inbound nat-yes" data-i18n="nat_in_nopat">能（端口不变）</td>
                <td data-i18n="nat_note_nopat">有 NAT 但只做 IP 转换、不改端口（常见于企业网关）。外部端口固定，打洞容易。</td>
              </tr>
              <tr>
                <td class="raw"><span class="mono">FullCone</span><br><span class="nat-zh" data-i18n="nat_type_fullcone" data-nat-dup="1">完全锥形</span></td>
                <td class="inbound nat-yes" data-i18n="nat_in_fullcone">能（任何人）</td>
                <td data-i18n="nat_note_fullcone">内网主机一旦向某个地址发过包，任何外部主机都能用这个映射地址连回来。打洞最容易成功。</td>
              </tr>
              <tr>
                <td class="raw"><span class="mono">Restricted</span><br><span class="nat-zh" data-i18n="nat_type_restricted" data-nat-dup="1">受限锥形（IP 受限）</span></td>
                <td class="inbound nat-maybe" data-i18n="nat_in_restricted">仅同 IP</td>
                <td data-i18n="nat_note_restricted">只有内网主机曾经发包过去的那个外部 IP 能连回来（端口不限）。</td>
              </tr>
              <tr>
                <td class="raw"><span class="mono">PortRestricted</span><br><span class="nat-zh" data-i18n="nat_type_portrestricted" data-nat-dup="1">端口受限锥形</span></td>
                <td class="inbound nat-maybe" data-i18n="nat_in_portrestricted">仅同 IP:端口</td>
                <td data-i18n="nat_note_portrestricted">只有内网主机曾经发包过去的那个 IP+端口能连回来。有公网 IP 的 VPS 常见这种。</td>
              </tr>
              <tr>
                <td class="raw"><span class="mono">Symmetric</span><br><span class="nat-zh" data-i18n="nat_type_symmetric" data-nat-dup="1">对称型</span></td>
                <td class="inbound nat-no" data-i18n="nat_in_symmetric">不能</td>
                <td data-i18n="nat_note_symmetric">每换一个目标地址就分配一个新的外部端口。为联系协调服务器产生的映射，和对方要连过来的那个不是同一个，打洞基本无效。</td>
              </tr>
              <tr>
                <td class="raw"><span class="mono">SymUdpFirewall</span><br><span class="nat-zh" data-i18n="nat_type_symudpfirewall" data-nat-dup="1">对称型（UDP 防火墙）</span></td>
                <td class="inbound nat-no" data-i18n="nat_in_symudpfirewall">不能</td>
                <td data-i18n="nat_note_symudpfirewall">检测到 UDP 出站被特殊处理，端口行为类似对称型。EasyTier 按硬对称处理。</td>
              </tr>
              <tr>
                <td class="raw"><span class="mono">SymmetricEasyInc</span><br><span class="nat-zh" data-i18n="nat_type_symmetriceasyinc" data-nat-dup="1">对称型（端口递增）</span></td>
                <td class="inbound nat-no" data-i18n="nat_in_symmetriceasyinc">不能（可猜端口）</td>
                <td data-i18n="nat_note_symmetriceasyinc">EasyTier 自己细分的对称型：外部端口虽随目标变化，但总是递增且增量小于 100。打洞时可以「猜下一个端口」，两端都是这种类型时有机会直连。</td>
              </tr>
              <tr>
                <td class="raw"><span class="mono">SymmetricEasyDec</span><br><span class="nat-zh" data-i18n="nat_type_symmetriceasydec" data-nat-dup="1">对称型（端口递减）</span></td>
                <td class="inbound nat-no" data-i18n="nat_in_symmetriceasydec">不能（可猜端口）</td>
                <td data-i18n="nat_note_symmetriceasydec">同上，但外部端口是递减的（新映射比已见的最大端口小不到 100）。</td>
              </tr>
            </tbody>
          </table>
        </div>

        <h3 data-i18n="nat_help_punch_title">打洞为什么对对称型无效</h3>
        <p data-i18n="nat_help_punch_body">打洞的原理是「双方同时向对方发包，把对方的映射端口打通」。前提是：A 为了联系协调服务器（或 B）而产生的映射，和 B 要连过来时用到的映射，必须是同一个。锥形 NAT 满足这个前提；对称型不满足——A 每换一个目标就换一个外部端口，于是 A 告诉 B 的端口，和 B 真正要连的那个端口对不上。</p>

        <h3 data-i18n="nat_help_matrix_title">谁能和谁能直连</h3>
        <p data-i18n="nat_help_matrix_body">EasyTier 的判定（源码 easytier-core/src/connectivity/hole_punch/udp/common.rs）：锥形 ↔ 锥形 可以直连；硬对称 → 锥形 可以（由对称型一侧主动打）；锥形 → 硬对称 不行；硬对称 ↔ 硬对称 不行；两端都是「端口可猜」的对称型时，Peer ID 较小的一侧主动猜端口，有机会直连。</p>

        <h3 data-i18n="nat_help_meaning_title">这对本页面意味着什么</h3>
        <ul>
          <li data-i18n="nat_help_meaning_relay">两端都是对称型（或一端硬对称）时，它们之间只能走中继（relay）。中继要经过本节点转发，延迟 = 两段之和 + 中继开销，页面上 Cost 会显示 relay(n)。</li>
          <li data-i18n="nat_help_meaning_acl">本页面的「拉黑」只拦经过本节点的流量，p2p 直连拦不住——上面的警告横幅已经说过，这里只是互相印证：NAT 越宽松，两端越容易打成直连，拉黑就越难拦住它们。</li>
        </ul>

        <h3 data-i18n="nat_help_data_title">实测数据（会随网络变化）</h3>
        <p data-i18n="nat_help_data">实测（会随网络变化）：本机是 PortRestricted，有公网 IP，谁都能连它；node-b 和 node-c 在不同网络下会在 Symmetric 和 SymmetricEasyInc 之间切换（手机热点通常是 Symmetric）。当两端都是对称型、打不通洞时，页面上 node-b ↔ node-c 显示 relay(2)，延迟约 368–369ms。</p>
      </div>
    </details>

    <p class="hint" data-i18n="hint_block">拉黑会给对端虚拟 IP 加一条 ACL 拒绝规则并重启 easytier（重启期间 VPN 短暂断开）。ACL 只拦截经过本节点的流量；已打成 p2p 直连的对端之间不受影响。</p>
  </section>

  <section class="panel">
    <h2 data-i18n="panel_blacklist">黑名单</h2>
    <div id="blacklist-body"><span class="empty">-</span></div>
    <p class="hint" data-i18n="hint_blacklist">黑名单规则写在 __CONFIG_FILE__，由本页面维护；取消拉黑后同样需要重启 easytier。</p>
  </section>

  <section class="panel">
    <h2 data-i18n="panel_secret">密钥管理</h2>
    <table class="kv">
      <tbody>
        <tr>
          <th><span data-i18n="net_name">网络名称</span></th>
          <td class="mono" id="net-name">-</td>
        </tr>
        <tr>
          <th><span data-i18n="net_secret">网络密钥</span></th>
          <td>
            <div class="secret-row">
              <span class="secret-val" id="net-secret">********</span>
              <button class="small" id="btn-toggle-secret" data-i18n="btn_show">显示</button>
              <button class="small danger" id="btn-rotate" data-i18n="btn_rotate">轮换密钥</button>
            </div>
            <p class="hint" data-i18n="hint_rotate">轮换密钥会改 systemd unit 里的 --network-secret 并重启 easytier，所有设备都会被踢下线，必须把新密钥分发给每一台设备才能重新连上。</p>
          </td>
        </tr>
      </tbody>
    </table>
  </section>

  <section class="panel">
    <details class="logs" id="logs-box">
      <summary data-i18n="logs_title">最近日志（journalctl -u easytier）</summary>
      <pre class="log" id="log-body">加载中…</pre>
    </details>
  </section>

  <section class="panel">
    <details id="settings-box">
      <summary data-i18n="panel_settings">设置</summary>
      <h2 data-i18n="acct_title">登录账号</h2>
      <form class="acct" id="acct-form" autocomplete="off">
        <div>
          <label for="acct-user" data-i18n="acct_user">用户名</label>
          <input type="text" id="acct-user" name="username" autocomplete="username" spellcheck="false">
        </div>
        <div>
          <label for="acct-current" data-i18n="acct_current">当前密码（修改时必须填写）</label>
          <input type="password" id="acct-current" name="current_password" autocomplete="current-password">
        </div>
        <div>
          <label for="acct-new" data-i18n="acct_new">新密码（至少 12 位）</label>
          <input type="password" id="acct-new" name="new_password" autocomplete="new-password">
        </div>
        <div>
          <label for="acct-confirm" data-i18n="acct_confirm">确认新密码</label>
          <input type="password" id="acct-confirm" name="confirm_password" autocomplete="new-password">
        </div>
        <div>
          <button type="submit" class="primary" id="btn-save-acct" data-i18n="btn_save">保存</button>
        </div>
        <div class="form-status" id="acct-status"></div>
      </form>
      <p class="hint" data-i18n="hint_acct">改完立即生效，无需重启服务；页面上填写的用户名/密码会写入 /opt/easytier-admin/.htpasswd（PBKDF2-SHA256，权限 600）。如果网页进不去，也可以在 VPS 上用命令行改：sudo python3 /opt/easytier-admin/set-password.py</p>
    </details>
  </section>

  <footer>
    <span data-i18n="footer_auto">每 10 秒自动刷新</span> ·
    <span data-i18n="footer_updated">上次更新</span> <span id="updated">-</span> ·
    <a href="/api/status" style="color:var(--accent)">/api/status</a>
  </footer>
</div>

<script>
(function () {
  "use strict";

  var AUTO_MS = 10000;
  var LANG_KEY = "easytier-admin-lang";

  var I18N = {
    zh: {
      title: "EasyTier 共享节点管理",
      badge_version: "版本",
      badge_uptime: "运行",
      badge_peers: "对端",
      btn_refresh: "刷新",
      btn_restart: "重启服务",
      panel_node: "本节点信息",
      panel_peers: "对端列表",
      panel_blacklist: "黑名单",
      panel_secret: "密钥管理",
      col_hostname: "主机名",
      col_ipv4: "虚拟 IP",
      col_cost: "Cost",
      col_lat: "延迟(ms)",
      col_loss: "丢包",
      col_rx: "接收",
      col_tx: "发送",
      col_tunnel: "隧道",
      col_nat: "NAT",
      col_version: "版本",
      col_peerid: "Peer ID",
      col_actions: "操作",
      nat_type_unknown: "未知",
      nat_type_openinternet: "公网直连",
      nat_type_nopat: "无端口转换",
      nat_type_fullcone: "完全锥形",
      nat_type_restricted: "受限锥形（IP 受限）",
      nat_type_portrestricted: "端口受限锥形",
      nat_type_symmetric: "对称型",
      nat_type_symudpfirewall: "对称型（UDP 防火墙）",
      nat_type_symmetriceasyinc: "对称型（端口递增）",
      nat_type_symmetriceasydec: "对称型（端口递减）",
      nat_in_unknown: "不确定",
      nat_in_openinternet: "能",
      nat_in_nopat: "能（端口不变）",
      nat_in_fullcone: "能（任何人）",
      nat_in_restricted: "仅同 IP",
      nat_in_portrestricted: "仅同 IP:端口",
      nat_in_symmetric: "不能",
      nat_in_symudpfirewall: "不能",
      nat_in_symmetriceasyinc: "不能（可猜端口）",
      nat_in_symmetriceasydec: "不能（可猜端口）",
      nat_note_unknown: "探测不到 NAT 信息：可用的 STUN 服务器不足 2 个，或 UDP 被防火墙拦了。此时无法判断能否打洞，通常只能走中继。",
      nat_note_openinternet: "有独立公网 IP，没有 NAT。谁都能直接连进来，打洞必然成功。",
      nat_note_nopat: "有 NAT 但只做 IP 转换、不改端口（常见于企业网关）。外部端口固定，打洞容易。",
      nat_note_fullcone: "内网主机一旦向某个地址发过包，任何外部主机都能用这个映射地址连回来。打洞最容易成功。",
      nat_note_restricted: "只有内网主机曾经发包过去的那个外部 IP 能连回来（端口不限）。",
      nat_note_portrestricted: "只有内网主机曾经发包过去的那个 IP+端口能连回来。有公网 IP 的 VPS 常见这种。",
      nat_note_symmetric: "每换一个目标地址就分配一个新的外部端口。为联系协调服务器产生的映射，和对方要连过来的那个不是同一个，打洞基本无效。",
      nat_note_symudpfirewall: "检测到 UDP 出站被特殊处理，端口行为类似对称型。EasyTier 按硬对称处理。",
      nat_note_symmetriceasyinc: "EasyTier 自己细分的对称型：外部端口虽随目标变化，但总是递增且增量小于 100。打洞时可以「猜下一个端口」，两端都是这种类型时有机会直连。",
      nat_note_symmetriceasydec: "同上，但外部端口是递减的（新映射比已见的最大端口小不到 100）。",
      nat_help_title: "NAT 类型说明（点开看区别）",
      nat_help_intro: "NAT（网络地址转换）让内网机器能上网，代价是「出站容易、入站难」：内网主动发出去的包会被路由器记下一条映射，外部主动发进来的包没有对应映射，直接被丢掉。EasyTier 能不能打洞直连，取决于两端 NAT 的类型。",
      nat_help_what_title: "NAT 是什么，为什么影响联机",
      nat_help_what: "家用宽带、手机热点、云服务器安全组背后几乎都有 NAT。两台设备想直接通信，必须让「对方发过来的包」能找到自己：要么有公网 IP，要么路由器愿意为这次连接临时开一个洞（打洞 / hole punching）。NAT 越「对称」，洞越难开。",
      nat_help_table_title: "NAT 类型一览",
      nat_help_col_type: "类型",
      nat_help_col_inbound: "别人能主动连你吗",
      nat_help_col_note: "说明",
      nat_help_punch_title: "打洞为什么对对称型无效",
      nat_help_punch_body: "打洞的原理是「双方同时向对方发包，把对方的映射端口打通」。前提是：A 为了联系协调服务器（或 B）而产生的映射，和 B 要连过来时用到的映射，必须是同一个。锥形 NAT 满足这个前提；对称型不满足——A 每换一个目标就换一个外部端口，于是 A 告诉 B 的端口，和 B 真正要连的那个端口对不上。",
      nat_help_matrix_title: "谁能和谁能直连",
      nat_help_matrix_body: "EasyTier 的判定（源码 easytier-core/src/connectivity/hole_punch/udp/common.rs）：锥形 ↔ 锥形 可以直连；硬对称 → 锥形 可以（由对称型一侧主动打）；锥形 → 硬对称 不行；硬对称 ↔ 硬对称 不行；两端都是「端口可猜」的对称型时，Peer ID 较小的一侧主动猜端口，有机会直连。",
      nat_help_meaning_title: "这对本页面意味着什么",
      nat_help_meaning_relay: "两端都是对称型（或一端硬对称）时，它们之间只能走中继（relay）。中继要经过本节点转发，延迟 = 两段之和 + 中继开销，页面上 Cost 会显示 relay(n)。",
      nat_help_meaning_acl: "本页面的「拉黑」只拦经过本节点的流量，p2p 直连拦不住——上面的警告横幅已经说过，这里只是互相印证：NAT 越宽松，两端越容易打成直连，拉黑就越难拦住它们。",
      nat_help_data_title: "实测数据（会随网络变化）",
      nat_help_data: "实测（会随网络变化）：本机是 PortRestricted，有公网 IP，谁都能连它；node-b 和 node-c 在不同网络下会在 Symmetric 和 SymmetricEasyInc 之间切换（手机热点通常是 Symmetric）。当两端都是对称型、打不通洞时，页面上 node-b ↔ node-c 显示 relay(2)，延迟约 368–369ms。",
      cost_local: "本机",
      cost_p2p: "p2p 直连",
      cost_relay: "中继",
      tag_self: "本机",
      tag_blocked: "已拉黑",
      btn_block: "拉黑",
      btn_unblock: "取消拉黑",
      btn_show: "显示",
      btn_hide: "隐藏",
      btn_rotate: "轮换密钥",
      btn_confirm: "确认轮换",
      btn_cancel: "取消",
      net_name: "网络名称",
      net_secret: "网络密钥",
      no_peers: "暂无对端",
      loading: "加载中…",
      not_assigned: "（未分配）",
      node_vip: "虚拟 IP",
      node_hostname: "主机名",
      node_peerid: "Peer ID",
      node_pub4: "公网 IPv4",
      node_pub6: "公网 IPv6",
      node_stun: "UDP Stun 类型",
      node_if: "接口 IPv4",
      node_inst: "Instance ID",
      node_net: "网络名称 / 私有模式",
      node_listen: "监听端口",
      svc_active: "服务运行中 (active)",
      svc_inactive: "服务未运行 ({state})",
      svc_checking: "检测中…",
      log_loading: "加载中…",
      log_fail: "日志获取失败：{err}",
      logs_title: "最近日志（journalctl -u easytier）",
      footer_auto: "每 10 秒自动刷新",
      footer_updated: "上次更新",
      hint_block: "拉黑会给对端虚拟 IP 加一条 ACL 拒绝规则并重启 easytier（重启期间 VPN 短暂断开）。ACL 只拦截经过本节点的流量；已打成 p2p 直连的对端之间不受影响。",
      hint_blacklist: "黑名单规则写在 __CONFIG_FILE__，由本页面维护；取消拉黑后同样需要重启 easytier。",
      hint_rotate: "轮换密钥会改 systemd unit 里的 --network-secret 并重启 easytier，所有设备都会被踢下线，必须把新密钥分发给每一台设备才能重新连上。",
      hint_no_acl: "当前节点未启用 ACL 配置文件，拉黑会先自动把 -c __CONFIG_FILE__ 加到 systemd unit。",
      warn_acl_title: "注意：拉黑不等于完全踢出",
      warn_acl_body: "ACL 只拦截「经过本节点」的流量。如果两台设备之间已经打成 p2p 直连，它们的直连流量不经过本节点，拉黑无法阻断。本节点自身承载的流量、以及必须经本节点中继的流量会被拦住。拉黑后建议同时轮换密钥，才能真正把所有设备踢下线。",
      panel_settings: "设置",
      acct_title: "登录账号",
      acct_user: "用户名",
      acct_current: "当前密码（修改时必须填写）",
      acct_new: "新密码（至少 12 位）",
      acct_confirm: "确认新密码",
      btn_save: "保存",
      hint_acct: "改完立即生效，无需重启服务；页面上填写的用户名/密码会写入 /opt/easytier-admin/.htpasswd（PBKDF2-SHA256，权限 600）。如果网页进不去，也可以在 VPS 上用命令行改：sudo python3 /opt/easytier-admin/set-password.py",
      acct_saving: "保存中…",
      acct_ok: "已保存，立即生效（无需重启服务）。请用新的用户名/密码重新登录。",
      acct_fail: "修改失败：{err}",
      acct_load_fail: "读取用户名失败：{err}",
      acct_need_current: "请先填写当前密码",
      empty_blacklist: "黑名单为空，所有对端都可以正常连接。",
      confirm_restart: "确定要重启 easytier 服务吗？重启期间 VPN 会短暂断开。",
      confirm_block: "确定要拉黑 {host}（{ip}）吗？\n\n会给该 IP 加一条 ACL 拒绝规则并重启 easytier，重启期间所有设备都会短暂断开。",
      confirm_rotate: "轮换密钥会踢掉所有设备，必须把新密钥分发给每一台设备才能重新连上。\n\n请输入 YES 确认轮换：",
      rotate_mismatch: "输入不匹配，已取消。",
      alert_err_401: "认证失败（401），请重新登录",
      alert_status_fail: "获取状态失败：{err}",
      alert_restarting: "正在重启 easytier 服务…",
      alert_restart_ok: "重启完成，服务已恢复 active。",
      alert_restart_fail: "重启可能失败：{err}",
      alert_restart_req_fail: "重启请求失败：{err}",
      alert_block_ok: "已拉黑 {ip}，easytier 已重启。",
      alert_block_fail: "拉黑失败：{err}",
      alert_unblock_ok: "已取消拉黑 {ip}，easytier 已重启。",
      alert_unblock_fail: "取消拉黑失败：{err}",
      alert_rotate_ok: "密钥已轮换，新密钥：{new}。请立刻把它分发给所有设备。",
      alert_rotate_fail: "轮换失败：{err}",
      alert_blocked_hint: "拉黑只影响经过本节点的流量；若该对端与其他设备是 p2p 直连，直连流量不受影响。",
      alert_service_down: "easytier 服务当前不是 active 状态，可点击「重启服务」尝试恢复。",
      alert_partial: "部分状态采集失败：{errs}",
      err_unknown: "未知错误",
      restarting: "重启中…",
      blocking: "处理中…"
    },
    en: {
      title: "EasyTier Shared Node Admin",
      badge_version: "Version",
      badge_uptime: "Uptime",
      badge_peers: "Peers",
      btn_refresh: "Refresh",
      btn_restart: "Restart",
      panel_node: "Node Information",
      panel_peers: "Peers",
      panel_blacklist: "Blocklist",
      panel_secret: "Key Management",
      col_hostname: "Hostname",
      col_ipv4: "Virtual IP",
      col_cost: "Cost",
      col_lat: "Latency(ms)",
      col_loss: "Loss",
      col_rx: "RX",
      col_tx: "TX",
      col_tunnel: "Tunnel",
      col_nat: "NAT",
      col_version: "Version",
      col_peerid: "Peer ID",
      col_actions: "Actions",
      nat_type_unknown: "Unknown",
      nat_type_openinternet: "OpenInternet",
      nat_type_nopat: "NoPAT",
      nat_type_fullcone: "FullCone",
      nat_type_restricted: "Restricted",
      nat_type_portrestricted: "PortRestricted",
      nat_type_symmetric: "Symmetric",
      nat_type_symudpfirewall: "SymUdpFirewall",
      nat_type_symmetriceasyinc: "SymmetricEasyInc",
      nat_type_symmetriceasydec: "SymmetricEasyDec",
      nat_in_unknown: "Unknown",
      nat_in_openinternet: "Yes",
      nat_in_nopat: "Yes (port preserved)",
      nat_in_fullcone: "Yes (anyone)",
      nat_in_restricted: "Same IP only",
      nat_in_portrestricted: "Same IP:port only",
      nat_in_symmetric: "No",
      nat_in_symudpfirewall: "No",
      nat_in_symmetriceasyinc: "No (port guessable)",
      nat_in_symmetriceasydec: "No (port guessable)",
      nat_note_unknown: "NAT type could not be detected: fewer than two usable STUN servers, or UDP blocked. Hole punching cannot be predicted; relay is the usual fallback.",
      nat_note_openinternet: "A dedicated public IP, no NAT. Anyone can connect in directly; punching always succeeds.",
      nat_note_nopat: "NAT that rewrites only the IP, not the port (common on enterprise gateways). The external port stays fixed, so punching is easy.",
      nat_note_fullcone: "Once the internal host sends to an address, any external host can come back through that mapping. Punching succeeds most easily.",
      nat_note_restricted: "Only the external IP the internal host has sent to can come back (any port).",
      nat_note_portrestricted: "Only the exact IP+port the internal host has sent to can come back. Common on VPSes that own a public IP.",
      nat_note_symmetric: "Every new destination gets a fresh external port. The mapping created to reach the coordination server is not the one the peer needs to reach you, so punching fails.",
      nat_note_symudpfirewall: "UDP outbound is treated specially; port behaviour looks symmetric. EasyTier treats it as hard symmetric.",
      nat_note_symmetriceasyinc: "EasyTier's own refinement: the external port still varies by destination but always increases by less than 100, so punching can guess the next port. Two such peers have a chance of connecting directly.",
      nat_note_symmetriceasydec: "Same as above, but the external port decreases (the new mapping is less than 100 below the largest seen).",
      nat_help_title: "NAT types explained (click to expand)",
      nat_help_intro: "NAT lets machines behind a router get online, at the cost of \"outbound easy, inbound hard\": the router remembers a mapping for packets you send out, but an unsolicited inbound packet has no mapping and is dropped. Whether EasyTier can punch a direct hole depends on both ends' NAT types.",
      nat_help_what_title: "What NAT is and why it matters",
      nat_help_what: "Home broadband, phone hotspots and cloud security groups almost all sit behind NAT. For two devices to talk directly, an inbound packet must find its way in: either you own a public IP, or the router agrees to open a temporary hole for this connection (hole punching). The more \"symmetric\" the NAT, the harder the hole.",
      nat_help_table_title: "NAT types at a glance",
      nat_help_col_type: "Type",
      nat_help_col_inbound: "Can others reach you?",
      nat_help_col_note: "Notes",
      nat_help_punch_title: "Why hole punching fails on symmetric NAT",
      nat_help_punch_body: "Hole punching works by having both sides send to each other at the same time, opening each other's mapping. The precondition: the mapping A created to reach the coordination server (or B) must be the same one B needs to reach A. Cone NAT satisfies this; symmetric NAT does not — A gets a different external port for every destination, so the port A tells B is not the port B actually needs.",
      nat_help_matrix_title: "Who can connect to whom",
      nat_help_matrix_body: "EasyTier's matrix (easytier-core/src/connectivity/hole_punch/udp/common.rs): cone ↔ cone can connect directly; hard-symmetric → cone works (the symmetric side initiates); cone → hard-symmetric does not; hard ↔ hard does not; when both ends are \"guessable\" symmetric, the peer with the smaller Peer ID guesses ports and they may connect directly.",
      nat_help_meaning_title: "What this means on this page",
      nat_help_meaning_relay: "If both ends are symmetric (or one is hard-symmetric), they can only go through a relay. A relay is forwarded by this node, so latency is the sum of both legs plus relay overhead; the Cost column shows relay(n).",
      nat_help_meaning_acl: "The \"Block\" button on this page only filters traffic transiting this node; p2p direct traffic cannot be blocked. The warning banner above already says this — it is worth repeating: the friendlier the NAT, the more likely two peers go direct, and the harder they are to block.",
      nat_help_data_title: "Observed on this network (varies)",
      nat_help_data: "Observed on this network (varies): the local node is PortRestricted with a public IP, so anyone can reach it; node-b and node-c switch between Symmetric and SymmetricEasyInc depending on their network (a phone hotspot is usually Symmetric). When both ends are symmetric and punching fails, node-b ↔ node-c shows relay(2) with about 368–369 ms latency.",
      cost_local: "Local",
      cost_p2p: "p2p direct",
      cost_relay: "Relayed",
      tag_self: "local",
      tag_blocked: "blocked",
      btn_block: "Block",
      btn_unblock: "Unblock",
      btn_show: "Show",
      btn_hide: "Hide",
      btn_rotate: "Rotate key",
      btn_confirm: "Confirm rotation",
      btn_cancel: "Cancel",
      net_name: "Network name",
      net_secret: "Network secret",
      no_peers: "No peers",
      loading: "Loading…",
      not_assigned: "(not assigned)",
      node_vip: "Virtual IP",
      node_hostname: "Hostname",
      node_peerid: "Peer ID",
      node_pub4: "Public IPv4",
      node_pub6: "Public IPv6",
      node_stun: "UDP Stun type",
      node_if: "Interface IPv4",
      node_inst: "Instance ID",
      node_net: "Network name / private mode",
      node_listen: "Listeners",
      svc_active: "Service active",
      svc_inactive: "Service not running ({state})",
      svc_checking: "Checking…",
      log_loading: "Loading…",
      log_fail: "Failed to load logs: {err}",
      logs_title: "Recent logs (journalctl -u easytier)",
      footer_auto: "Auto-refresh every 10s",
      footer_updated: "Last update",
      hint_block: "Blocking adds an ACL deny rule for the peer's virtual IP and restarts easytier (brief VPN interruption). ACL only filters traffic that transits this node; peers already connected p2p directly are unaffected.",
      hint_blacklist: "Blocklist rules live in __CONFIG_FILE__ and are managed by this page; unblocking also restarts easytier.",
      hint_rotate: "Rotating the key rewrites --network-secret in the systemd unit and restarts easytier. Every device gets kicked off and must be given the new key to reconnect.",
      hint_no_acl: "ACL config file is not enabled yet; blocking will add -c __CONFIG_FILE__ to the systemd unit first.",
      warn_acl_title: "Note: blocking is not a full kick",
      warn_acl_body: "ACL only filters traffic that transits this node. If two devices already have a p2p direct connection, their direct traffic never passes through this node and cannot be blocked. Traffic destined to this node itself and traffic that must be relayed through this node will be filtered. After blocking, rotate the key as well if you really need to kick every device off.",
      panel_settings: "Settings",
      acct_title: "Login account",
      acct_user: "Username",
      acct_current: "Current password (required to change)",
      acct_new: "New password (min 12 chars)",
      acct_confirm: "Confirm new password",
      btn_save: "Save",
      hint_acct: "Takes effect immediately, no restart needed. The username/password entered here is written to /opt/easytier-admin/.htpasswd (PBKDF2-SHA256, mode 600). If you cannot reach this page, change it on the VPS with: sudo python3 /opt/easytier-admin/set-password.py",
      acct_saving: "Saving…",
      acct_ok: "Saved. Takes effect immediately (no restart needed). Please sign in with the new username/password.",
      acct_fail: "Change failed: {err}",
      acct_load_fail: "Failed to read username: {err}",
      acct_need_current: "Please fill in the current password first",
      empty_blacklist: "Blocklist is empty; every peer can connect normally.",
      confirm_restart: "Restart the easytier service? The VPN will drop briefly.",
      confirm_block: "Block {host} ({ip})?\n\nAn ACL deny rule will be added for this IP and easytier will restart, briefly dropping every device.",
      confirm_rotate: "Rotating the key kicks every device off; the new key must be redistributed to each device before they can reconnect.\n\nType YES to confirm rotation:",
      rotate_mismatch: "Input did not match; rotation cancelled.",
      alert_err_401: "Authentication failed (401), please sign in again",
      alert_status_fail: "Failed to load status: {err}",
      alert_restarting: "Restarting easytier…",
      alert_restart_ok: "Restart finished, service is active again.",
      alert_restart_fail: "Restart may have failed: {err}",
      alert_restart_req_fail: "Restart request failed: {err}",
      alert_block_ok: "Blocked {ip}; easytier restarted.",
      alert_block_fail: "Failed to block: {err}",
      alert_unblock_ok: "Unblocked {ip}; easytier restarted.",
      alert_unblock_fail: "Failed to unblock: {err}",
      alert_rotate_ok: "Key rotated. New key: {new}. Distribute it to every device now.",
      alert_rotate_fail: "Rotation failed: {err}",
      alert_blocked_hint: "Blocking only affects traffic transiting this node; p2p direct traffic between other peers is unaffected.",
      alert_service_down: "easytier is not active. Click \"Restart\" to try to recover it.",
      alert_partial: "Some status fields failed to load: {errs}",
      err_unknown: "unknown error",
      restarting: "Restarting…",
      blocking: "Working…"
    }
  };

  var lang = "zh";
  var secretVisible = false;
  var lastStatus = null;
  var busy = false;

  var el = function (id) { return document.getElementById(id); };
  // 页面若以 https://user:pass@host/ 形式打开，相对 URL 会继承 URL 里的凭据，
  // Chrome 会直接拒绝这类 fetch。这里显式拼出不含凭据的绝对地址。
  var apiUrl = function (path) { return location.protocol + "//" + location.host + path; };
  var esc = function (s) {
    return String(s === null || s === undefined ? "" : s)
      .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;").replace(/'/g, "&#39;");
  };
  var t = function (key, params) {
    var dict = I18N[lang] || I18N.zh;
    var text = dict[key];
    if (text === undefined) text = (I18N.zh[key] !== undefined ? I18N.zh[key] : key);
    if (params) {
      Object.keys(params).forEach(function (k) {
        text = text.replace(new RegExp("\\{" + k + "\\}", "g"), String(params[k]));
      });
    }
    return text;
  };

  // --- NAT 类型中英对照 ---------------------------------------------------
  // 枚举来源：easytier-proto/proto/common.proto（EasyTier 2.6.4，共 10 个值）。
  // 后端已经把数字下标归一化成枚举名，这里只负责「枚举名 -> 当前语言的叫法」。
  var NAT_KEYS = ["unknown", "openinternet", "nopat", "fullcone", "restricted",
    "portrestricted", "symmetric", "symudpfirewall", "symmetriceasyinc", "symmetriceasydec"];

  function natKey(raw) {
    var text = String(raw === null || raw === undefined ? "" : raw);
    var flat = text.replace(/[^0-9A-Za-z]/g, "").toLowerCase();
    for (var i = 0; i < NAT_KEYS.length; i++) {
      if (NAT_KEYS[i] === flat) return NAT_KEYS[i];
    }
    return "";
  }

  // NAT 单元格：中文模式显示中文叫法 + 灰色英文原名，英文模式显示英文原名。
  // title 里带上完整说明，鼠标悬停就能看到备注。
  function natCell(raw) {
    var text = String(raw === null || raw === undefined ? "" : raw).trim();
    if (!text) return '<span class="empty">-</span>';
    var key = natKey(text);
    if (!key) return esc(text);
    var label = t("nat_type_" + key);
    var note = t("nat_note_" + key);
    // 中文模式把英文原名和中文叫法都写进 tooltip；英文模式两者一样，只留一份
    var title = (lang === "zh")
      ? (text + " — " + label + (note ? "：" + note : ""))
      : (text + (note ? "：" + note : ""));
    if (lang === "zh") {
      return '<span class="nat-cell" title="' + esc(title) + '">' + esc(label) +
        ' <span class="nat-raw">' + esc(text) + "</span></span>";
    }
    return '<span class="nat-cell mono" title="' + esc(title) + '">' + esc(text) + "</span>";
  }

  var humanBytes = function (value) {
    var num = parseFloat(value);
    if (isNaN(num)) return "-";
    var units = ["B", "kB", "MB", "GB", "TB"];
    for (var i = 0; i < units.length; i++) {
      if (num < 1024 || i === units.length - 1) {
        return (i === 0) ? String(Math.round(num)) + " B" : num.toFixed(2) + " " + units[i];
      }
      num /= 1024;
    }
    return "-";
  };
  var uptimeText = function (status) {
    var secs = status.uptime_seconds;
    if (secs === null || secs === undefined) return "-";
    secs = Math.max(0, Math.floor(secs));
    var d = Math.floor(secs / 86400);
    var h = Math.floor((secs % 86400) / 3600);
    var m = Math.floor((secs % 3600) / 60);
    var s = secs % 60;
    if (lang === "zh") {
      if (d) return d + "天 " + h + "小时 " + m + "分";
      if (h) return h + "小时 " + m + "分 " + s + "秒";
      if (m) return m + "分 " + s + "秒";
      return s + "秒";
    }
    if (d) return d + "d " + h + "h " + m + "m";
    if (h) return h + "h " + m + "m " + s + "s";
    if (m) return m + "m " + s + "s";
    return s + "s";
  };

  function alert(msg, kind) {
    var box = el("alert");
    if (!msg) { box.style.display = "none"; box.textContent = ""; return; }
    box.className = "alert" + (kind ? " " + kind : "");
    box.textContent = msg;
    box.style.display = "block";
  }

  function applyI18n() {
    document.documentElement.lang = (lang === "zh") ? "zh-CN" : "en";
    document.title = t("title");
    var nodes = document.querySelectorAll("[data-i18n]");
    for (var i = 0; i < nodes.length; i++) {
      var key = nodes[i].getAttribute("data-i18n");
      var text = t(key);
      if (text && text !== key) nodes[i].textContent = text;
    }
    // NAT 说明表的「类型」列：英文模式下中文叫法和英文原名重复，隐藏中文那一行
    var dups = document.querySelectorAll("[data-nat-dup]");
    for (var j = 0; j < dups.length; j++) {
      dups[j].style.display = (lang === "zh") ? "" : "none";
    }
    el("lang-select").value = lang;
  }

  function setLang(next) {
    lang = (next === "en") ? "en" : "zh";
    try { localStorage.setItem(LANG_KEY, lang); } catch (e) {}
    applyI18n();
    if (lastStatus) applyStatus(lastStatus);
    loadLogs();
  }

  function renderNode(node) {
    var rows = [
      [t("node_vip"), node.virtual_ipv4 || '<span class="empty">' + t("not_assigned") + "</span>"],
      [t("node_hostname"), node.hostname],
      [t("node_peerid"), node.peer_id],
      [t("node_pub4"), node.public_ipv4],
      [t("node_pub6"), node.public_ipv6],
      [t("node_stun"), natCell(node.nat_type_text || node.udp_nat_type)],
      [t("node_if"), chips(node.interface_ipv4)],
      [t("node_inst"), '<span class="mono">' + esc(node.instance_id) + "</span>"],
      [t("node_net"), esc(node.network_name) + " / " + esc(node.private_mode)],
      [t("node_listen"), chips(node.listeners)]
    ];
    var html = rows.map(function (r) {
      return "<tr><th>" + esc(r[0]) + "</th><td>" + (r[1] === "" || r[1] === null || r[1] === undefined
        ? '<span class="empty">-</span>' : r[1]) + "</td></tr>";
    }).join("");
    el("node-table").querySelector("tbody").innerHTML = html;
  }

  function chips(list) {
    if (!list || !list.length) return '<span class="empty">-</span>';
    return '<div class="chips">' + list.map(function (v) {
      return '<span class="tag mono">' + esc(v) + "</span>";
    }).join(" ") + "</div>";
  }

  function isBlocked(ip) {
    var net = (lastStatus && lastStatus.network) || {};
    var list = net.blacklist || [];
    for (var i = 0; i < list.length; i++) {
      if (list[i].ip === ip) return true;
    }
    return false;
  }

  function renderPeers(peers) {
    var tbody = el("peer-table").querySelector("tbody");
    if (!peers || !peers.length) {
      tbody.innerHTML = '<tr><td class="empty" colspan="12">' + t("no_peers") + "</td></tr>";
      return;
    }
    tbody.innerHTML = peers.map(function (p) {
      var self = p.cost === "Local";
      var blocked = isBlocked(p.ipv4);
      var costBase = String(p.cost || "").replace(/\(.*\)\s*$/, "");
      var costKey = (costBase === "Local") ? "cost_local" : (costBase === "p2p" ? "cost_p2p" : (costBase === "relay" ? "cost_relay" : ""));
      var costText = costKey ? t(costKey) : esc(p.cost);
      var actionBtn = self ? "" :
        (blocked
          ? '<button class="small" data-unblock="' + esc(p.ipv4) + '">' + t("btn_unblock") + "</button>"
          : '<button class="small danger" data-block="' + esc(p.ipv4) + '" data-host="' + esc(p.hostname) + '">' + t("btn_block") + "</button>");
      return "<tr>" +
        "<td>" + esc(p.hostname) + (self ? ' <span class="tag">' + t("tag_self") + "</span>" : "") + "</td>" +
        '<td class="mono' + (self ? " self" : "") + '">' + esc(p.ipv4 || "-") + "</td>" +
        "<td>" + costText + "</td>" +
        '<td class="mono">' + esc(p.lat) + "</td>" +
        '<td class="mono">' + esc(p.loss) + "</td>" +
        '<td class="mono">' + humanBytes(p.rx_bytes || p.rx) + "</td>" +
        '<td class="mono">' + humanBytes(p.tx_bytes || p.tx) + "</td>" +
        '<td class="mono">' + esc(p.tunnel) + "</td>" +
        "<td>" + natCell(p.nat) + "</td>" +
        '<td class="mono">' + esc(p.version) + "</td>" +
        '<td class="mono">' + esc(p.id) + "</td>" +
        "<td>" + (blocked ? '<span class="tag blocked">' + t("tag_blocked") + "</span> " : "") + actionBtn + "</td>" +
        "</tr>";
    }).join("");

    var buttons = tbody.querySelectorAll("button[data-block], button[data-unblock]");
    for (var i = 0; i < buttons.length; i++) {
      buttons[i].addEventListener("click", onPeerAction);
    }
  }

  function renderBlacklist(network) {
    var body = el("blacklist-body");
    var list = (network && network.blacklist) || [];
    if (!list.length) {
      body.innerHTML = '<span class="empty">' + t("empty_blacklist") + "</span>";
      return;
    }
    body.innerHTML = '<div class="chips">' + list.map(function (item) {
      var label = item.hostname ? (item.hostname + " (" + item.ip + ")") : item.ip;
      return '<span class="tag blocked mono">' + esc(label) + "</span>";
    }).join(" ") + "</div>";
  }

  function renderNetwork(network) {
    var net = network || {};
    el("net-name").textContent = net.network_name || "-";
    var secret = net.network_secret || "";
    var shown = secretVisible && secret;
    el("net-secret").textContent = secret ? (shown ? secret : "********") : "-";
    el("btn-toggle-secret").textContent = shown ? t("btn_hide") : t("btn_show");
    el("btn-toggle-secret").disabled = !secret;
    renderBlacklist(net);
  }

  function loadAccount() {
    return fetch(apiUrl("/api/account"), { credentials: "same-origin", cache: "no-store" })
      .then(function (r) {
        if (r.status === 401) throw new Error(t("alert_err_401"));
        if (!r.ok) throw new Error("HTTP " + r.status);
        return r.json();
      })
      .then(function (d) {
        if (d && d.username) el("acct-user").value = d.username;
      })
      .catch(function (e) { acctStatus(t("acct_load_fail", { err: e.message }), true); });
  }

  function acctStatus(msg, isErr) {
    var box = el("acct-status");
    box.textContent = msg || "";
    box.className = "form-status" + (msg ? (isErr ? " err" : " ok") : "");
  }

  function applyStatus(d) {
    lastStatus = d;
    var active = !!d.service_active;
    el("svc").className = "badge " + (active ? "ok" : "bad");
    el("svc-dot").className = "dot " + (active ? "ok" : "bad");
    el("svc-text").textContent = active ? t("svc_active") : t("svc_inactive", { state: d.service_state || "unknown" });
    el("ver").textContent = d.version || "-";
    el("uptime").textContent = uptimeText(d);
    el("pcount").textContent = (d.peer_count !== undefined ? d.peer_count : (d.peers || []).length);
    el("updated").textContent = d.time || "-";
    renderNode(d.node || {});
    renderPeers(d.peers || []);
    renderNetwork(d.network || {});
    var errs = (d.errors && (d.errors.node || d.errors.peer)) ? [d.errors.node, d.errors.peer].filter(Boolean) : [];
    if (!active) alert(t("alert_service_down"), "err");
    else if (errs.length) alert(t("alert_partial", { errs: errs.join("; ") }), "err");
    else alert("");
  }

  function loadStatus() {
    return fetch(apiUrl("/api/status"), { credentials: "same-origin", cache: "no-store" })
      .then(function (r) {
        if (r.status === 401) throw new Error(t("alert_err_401"));
        if (!r.ok) throw new Error("HTTP " + r.status);
        return r.json();
      })
      .then(applyStatus)
      .catch(function (e) { alert(t("alert_status_fail", { err: e.message }), "err"); });
  }

  function loadLogs() {
    return fetch(apiUrl("/api/logs"), { credentials: "same-origin", cache: "no-store" })
      .then(function (r) { return r.ok ? r.json() : { ok: false, error: "HTTP " + r.status }; })
      .then(function (d) {
        el("log-body").textContent = d.ok ? (d.lines || []).join("\n") : t("log_fail", { err: d.error || t("err_unknown") });
      })
      .catch(function (e) { el("log-body").textContent = t("log_fail", { err: e.message }); });
  }

  function refresh() {
    if (busy) return;
    busy = true;
    el("btn-refresh").disabled = true;
    Promise.all([loadStatus(), loadLogs()]).then(function () {
      busy = false;
      el("btn-refresh").disabled = false;
    });
  }

  function postJson(path, payload) {
    return fetch(apiUrl(path), {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload || {})
    }).then(function (r) {
      return r.json().then(function (d) { return { ok: r.ok, data: d }; });
    });
  }

  function onPeerAction(ev) {
    var btn = ev.currentTarget;
    var blockIp = btn.getAttribute("data-block");
    var unblockIp = btn.getAttribute("data-unblock");
    if (blockIp) {
      var host = btn.getAttribute("data-host") || blockIp;
      if (!window.confirm(t("confirm_block", { host: host, ip: blockIp }))) return;
      btn.disabled = true;
      btn.textContent = t("blocking");
      postJson("/api/block", { ip: blockIp, hostname: host })
        .then(function (res) {
          var d = res.data || {};
          if (d.ok) alert(t("alert_block_ok", { ip: blockIp }) + " " + t("alert_blocked_hint"), "ok");
          else alert(t("alert_block_fail", { err: d.error || d.message || ("HTTP " + (res.ok ? "" : "error")) }), "err");
        })
        .catch(function (e) { alert(t("alert_block_fail", { err: e.message }), "err"); })
        .then(function () { btn.disabled = false; btn.textContent = t("btn_block"); refresh(); });
    } else if (unblockIp) {
      btn.disabled = true;
      btn.textContent = t("blocking");
      postJson("/api/unblock", { ip: unblockIp })
        .then(function (res) {
          var d = res.data || {};
          if (d.ok) alert(t("alert_unblock_ok", { ip: unblockIp }), "ok");
          else alert(t("alert_unblock_fail", { err: d.error || d.message || ("HTTP " + (res.ok ? "" : "error")) }), "err");
        })
        .catch(function (e) { alert(t("alert_unblock_fail", { err: e.message }), "err"); })
        .then(function () { btn.disabled = false; btn.textContent = t("btn_unblock"); refresh(); });
    }
  }

  el("lang-select").addEventListener("change", function (ev) { setLang(ev.target.value); });

  el("acct-form").addEventListener("submit", function (ev) {
    ev.preventDefault();
    var username = el("acct-user").value.trim();
    var current = el("acct-current").value;
    var next = el("acct-new").value;
    var confirm = el("acct-confirm").value;
    if (!current) { acctStatus(t("acct_need_current"), true); return; }
    if (!next) { acctStatus(t("acct_fail", { err: t("acct_new") }), true); return; }
    var btn = el("btn-save-acct");
    btn.disabled = true;
    btn.textContent = t("acct_saving");
    acctStatus("", false);
    postJson("/api/account", {
      username: username,
      current_password: current,
      new_password: next,
      confirm_password: confirm
    })
      .then(function (res) {
        var d = res.data || {};
        if (d.ok) {
          acctStatus(d.message || t("acct_ok"), false);
          el("acct-current").value = "";
          el("acct-new").value = "";
          el("acct-confirm").value = "";
          if (d.username) el("acct-user").value = d.username;
        } else {
          acctStatus(t("acct_fail", { err: d.error || ("HTTP " + (res.ok ? "" : "error")) }), true);
        }
      })
      .catch(function (e) { acctStatus(t("acct_fail", { err: e.message }), true); })
      .then(function () {
        btn.disabled = false;
        btn.textContent = t("btn_save");
      });
  });

  el("btn-refresh").addEventListener("click", refresh);

  el("btn-toggle-secret").addEventListener("click", function () {
    secretVisible = !secretVisible;
    if (lastStatus) renderNetwork(lastStatus.network || {});
  });

  el("btn-restart").addEventListener("click", function () {
    if (!window.confirm(t("confirm_restart"))) return;
    var btn = el("btn-restart");
    btn.disabled = true;
    btn.textContent = t("restarting");
    alert(t("alert_restarting"), "");
    postJson("/api/restart")
      .then(function (res) {
        var d = res.data || {};
        if (d.ok) alert(t("alert_restart_ok"), "ok");
        else alert(t("alert_restart_fail", { err: d.stderr || d.stdout || ("HTTP " + (res.ok ? "" : "error")) }), "err");
      })
      .catch(function (e) { alert(t("alert_restart_req_fail", { err: e.message }), "err"); })
      .then(function () {
        btn.disabled = false;
        btn.textContent = t("btn_restart");
        refresh();
      });
  });

  el("btn-rotate").addEventListener("click", function () {
    var answer = window.prompt(t("confirm_rotate"), "");
    if (answer === null) return;
    if (answer.trim().toUpperCase() !== "YES") { alert(t("rotate_mismatch"), "err"); return; }
    var btn = el("btn-rotate");
    btn.disabled = true;
    btn.textContent = t("restarting");
    alert(t("alert_restarting"), "");
    postJson("/api/rotate-secret")
      .then(function (res) {
        var d = res.data || {};
        if (d.ok && d.new_secret) {
          secretVisible = true;
          alert(t("alert_rotate_ok", { new: d.new_secret }), "ok");
        } else {
          alert(t("alert_rotate_fail", { err: d.error || ("HTTP " + (res.ok ? "" : "error")) }), "err");
        }
      })
      .catch(function (e) { alert(t("alert_rotate_fail", { err: e.message }), "err"); })
      .then(function () {
        btn.disabled = false;
        btn.textContent = t("btn_rotate");
        refresh();
      });
  });

  (function initLang() {
    // 优先用 URL 参数 ?lang=zh|en（便于分享/截图），其次 localStorage，最后浏览器语言
    var saved = null;
    try {
      var match = location.search.match(/[?&]lang=(zh|en)/);
      if (match) saved = match[1];
    } catch (e) {}
    if (saved !== "zh" && saved !== "en") {
      try { saved = localStorage.getItem(LANG_KEY); } catch (e) {}
    }
    if (saved !== "zh" && saved !== "en") {
      var nav = (navigator.language || "zh").toLowerCase();
      saved = nav.indexOf("zh") === 0 ? "zh" : "en";
    }
    lang = saved;
  })();

  applyI18n();
  // 支持 #settings / #peers / #logs 直接展开对应折叠区块（便于分享与截图）
  (function openHashTarget() {
    var map = { settings: "settings-box", logs: "logs-box", "nat-help": "nat-help-box" };
    var key = (location.hash || "").replace("#", "");
    var id = map[key];
    if (id && el(id)) el(id).open = true;
  })();
  loadAccount();
  refresh();
  setInterval(refresh, AUTO_MS);
})();
</script>
</body>
</html>
"""

# 页面文案里的配置路径占位符，渲染前替换成实际生效的路径
PAGE_HTML = PAGE_HTML.replace("__CONFIG_FILE__", ACL_CONFIG_FILE)


# ----------------------------------------------------------------------------
# HTTP 服务
# ----------------------------------------------------------------------------
class Handler(BaseHTTPRequestHandler):
    server_version = "EasyTierAdmin/1.1"
    sys_version = ""

    # --- 工具 -------------------------------------------------------------
    def _send(self, code, body=b"", content_type="text/plain; charset=utf-8", extra=None):
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store, no-cache, must-revalidate")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "SAMEORIGIN")
        self.send_header("Referrer-Policy", "no-referrer")
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.end_headers()
        if body:
            self.wfile.write(body)

    def _json(self, code, payload, extra=None):
        body = json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8")
        self._send(code, body, "application/json; charset=utf-8", extra)

    def _unauthorized(self):
        self._send(
            401,
            b"401 Unauthorized\n",
            "text/plain; charset=utf-8",
            {"WWW-Authenticate": 'Basic realm="%s", charset="UTF-8"' % REALM},
        )

    def _check_auth(self):
        user, password = extract_basic_auth(self.headers.get("Authorization"))
        if user is None:
            return False
        # 用户名以 .htpasswd 为准（页面上可以改用户名），不再写死在代码里
        stored_user, stored_secret = load_stored_account()
        expected_user = stored_user or AUTH_USER
        if not hmac.compare_digest(user, expected_user):
            return False
        return password_matches(password, stored_secret)

    def _read_json_body(self):
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        if length <= 0:
            return {}
        try:
            raw = self.rfile.read(min(length, 1 << 20))
        except OSError:
            return {}
        try:
            data = json.loads(raw.decode("utf-8", "replace") or "{}")
        except ValueError:
            return {}
        return data if isinstance(data, dict) else {}

    def log_message(self, fmt, *args):
        sys.stderr.write(
            "%s - - [%s] %s\n"
            % (self.address_string(), self.log_date_time_string(), fmt % args)
        )

    # --- 路由 -------------------------------------------------------------
    def do_GET(self):
        if not self._check_auth():
            return self._unauthorized()
        path = self.path.split("?", 1)[0].rstrip("/") or "/"

        if path == "/":
            return self._send(302, b"", "text/plain; charset=utf-8", {"Location": "/admin"})
        if path in ("/admin", "/index.html"):
            return self._send(200, PAGE_HTML.encode("utf-8"), "text/html; charset=utf-8")
        if path == "/api/status":
            try:
                return self._json(200, collect_status())
            except Exception as exc:  # noqa: BLE001
                return self._json(500, {"ok": False, "error": str(exc)})
        if path == "/api/logs":
            try:
                return self._json(200, collect_logs())
            except Exception as exc:  # noqa: BLE001
                return self._json(500, {"ok": False, "error": str(exc)})
        if path == "/api/network":
            try:
                return self._json(200, {"ok": True, "network": collect_network_info()})
            except Exception as exc:  # noqa: BLE001
                return self._json(500, {"ok": False, "error": str(exc)})
        if path == "/api/account":
            # 只返回用户名，绝不返回密码或哈希
            username, _ = load_stored_account()
            return self._json(200, {"ok": True, "username": username or AUTH_USER})
        if path == "/api/health":
            return self._json(200, {"ok": True, "time": datetime.now().isoformat(timespec="seconds")})

        return self._send(404, b"404 Not Found\n")

    def do_POST(self):
        if not self._check_auth():
            return self._unauthorized()
        path = self.path.split("?", 1)[0].rstrip("/") or "/"
        payload = self._read_json_body()

        try:
            if path == "/api/restart":
                result = do_restart()
                return self._json(200 if result.get("ok") else 500, result)

            if path == "/api/block":
                result = do_block_peer(
                    str(payload.get("ip") or "").strip(),
                    str(payload.get("hostname") or "").strip(),
                )
                return self._json(200 if result.get("ok") else 500, result)

            if path == "/api/unblock":
                result = do_unblock_peer(str(payload.get("ip") or "").strip())
                return self._json(200 if result.get("ok") else 500, result)

            if path == "/api/rotate-secret":
                result = do_rotate_secret()
                return self._json(200 if result.get("ok") else 500, result)

            if path == "/api/account":
                # 只有一个账号：当前用户名取 .htpasswd 里的，新用户名由表单提交
                stored_user, _ = load_stored_account()
                code, result = change_account(
                    stored_user or AUTH_USER,
                    str(payload.get("current_password") or ""),
                    str(payload.get("username") or "").strip(),
                    str(payload.get("new_password") or ""),
                    str(payload.get("confirm_password") or ""),
                )
                return self._json(code, result)
        except Exception as exc:  # noqa: BLE001
            return self._json(500, {"ok": False, "error": str(exc)})

        return self._send(404, b"404 Not Found\n")

    def do_HEAD(self):
        if not self._check_auth():
            return self._unauthorized()
        path = self.path.split("?", 1)[0].rstrip("/") or "/"
        if path in ("/admin", "/index.html"):
            return self._send(200, b"", "text/html; charset=utf-8")
        if path == "/":
            return self._send(302, b"", "text/plain; charset=utf-8", {"Location": "/admin"})
        return self._send(404, b"")


def main():
    if not os.path.exists(PASSWD_FILE):
        sys.stderr.write(
            "警告: 找不到 %s，所有请求都会被拒绝。请先用 admin:<密码或hash> 格式创建它（chmod 600）。\n"
            % PASSWD_FILE
        )
    if os.geteuid() != 0:
        sys.stderr.write("提示: 当前非 root 运行，将尝试用 sudo -n 调用 systemctl / easytier-cli。\n")

    httpd = ThreadingHTTPServer((HOST, PORT), Handler)
    httpd.daemon_threads = True
    sys.stderr.write(
        "EasyTier 管理页监听 http://%s:%d （路由 /admin, /api/status, /api/logs, /api/network, /api/restart, /api/block, /api/unblock, /api/rotate-secret）\n"
        % (HOST, PORT)
    )
    sys.stderr.flush()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()


if __name__ == "__main__":
    main()
