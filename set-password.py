#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
设置 / 轮换 EasyTier 管理页的登录口令。

用法:
    sudo python3 set-password.py                 # 生成随机强密码并写入 .htpasswd
    sudo python3 set-password.py 'MyPassw0rd'    # 用指定密码
    sudo python3 set-password.py --show          # 查看当前用户名
    sudo ET_ADMIN_PASSWD_FILE=/path/to/.htpasswd python3 set-password.py

写出的 .htpasswd 权限为 600，内容形如:
    admin:$pbkdf2sha256$260000$<salt>$<hash>

口令文件位置与 app.py 保持一致，优先级：
    环境变量 ET_ADMIN_PASSWD_FILE > 默认 /opt/easytier-admin/.htpasswd
"""

import base64
import hashlib
import hmac
import os
import secrets
import stat
import sys

PASSWD_FILE = os.environ.get("ET_ADMIN_PASSWD_FILE") or "/opt/easytier-admin/.htpasswd"
AUTH_USER = os.environ.get("ET_ADMIN_USER") or "admin"
PREFIX = "$pbkdf2sha256$"
ITERATIONS = 260000


def hash_password(password, iterations=ITERATIONS):
    salt = os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)
    return "%s%d$%s$%s" % (
        PREFIX,
        iterations,
        base64.b64encode(salt).decode("ascii"),
        base64.b64encode(digest).decode("ascii"),
    )


def verify(password, stored):
    if not stored.startswith(PREFIX):
        return hmac.compare_digest(password, stored)
    parts = stored.split("$")
    if len(parts) != 5 or parts[1] != "pbkdf2sha256":
        return False
    iterations, salt_b64, hash_b64 = parts[2], parts[3], parts[4]
    actual = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), base64.b64decode(salt_b64), int(iterations)
    )
    return hmac.compare_digest(actual, base64.b64decode(hash_b64))


def main():
    args = [a for a in sys.argv[1:]]

    if "--show" in args:
        try:
            with open(PASSWD_FILE, "r", encoding="utf-8") as fh:
                for line in fh:
                    if line.strip() and not line.startswith("#"):
                        print(line.split(":", 1)[0])
        except OSError as exc:
            print("读取失败: %s" % exc)
        return 0

    password = None
    for arg in args:
        if not arg.startswith("-"):
            password = arg
            break
    generated = password is None
    if generated:
        password = secrets.token_urlsafe(18)

    if len(password) < 8:
        print("密码太短（至少 8 位）", file=sys.stderr)
        return 2

    line = "%s:%s\n" % (AUTH_USER, hash_password(password))
    fd = os.open(PASSWD_FILE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(line)
    os.chmod(PASSWD_FILE, stat.S_IRUSR | stat.S_IWUSR)

    # 回读自检
    with open(PASSWD_FILE, "r", encoding="utf-8") as fh:
        stored = fh.read().strip().split(":", 1)[1]
    ok = verify(password, stored)
    print("已写入 %s (权限 %o)" % (PASSWD_FILE, stat.S_IMODE(os.stat(PASSWD_FILE).st_mode)))
    print("用户名: %s" % AUTH_USER)
    print("自检: %s" % ("OK" if ok else "FAILED"))
    if generated:
        print("新密码: %s" % password)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())