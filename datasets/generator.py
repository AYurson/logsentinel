#!/usr/bin/env python3
"""LogSentinel 仿真数据集生成器（见 docs/architecture.md 第 3.3 与第 10 节）。

纯 Python 标准库实现；给定 --seed 输出完全确定。生成 3 套严格符合 Ubuntu 原始
格式的场景包（auth.log / syslog / audit.log / manifest.json）到 --output。
"""
from __future__ import annotations

import argparse
import json
import random
import string
from datetime import datetime, timedelta, timezone
from pathlib import Path

HOST = "ubuntu-soc"
MON = ("Jan", "Feb", "Mar", "Apr", "May", "Jun",
       "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")
ATTACKER_IP = "185.220.101.45"


def T(y, mo, d, h, mi, s=0):
    return datetime(y, mo, d, h, mi, s, tzinfo=timezone.utc)


def stamp(dt):
    return f"{MON[dt.month - 1]} {dt.day:2d} {dt.hour:02d}:{dt.minute:02d}:{dt.second:02d}"


def syslog_line(dt, proc, msg, pid=None):
    src = f"{proc}[{pid}]" if pid is not None else proc
    return f"{stamp(dt)} {HOST} {src}: {msg}"


def rand_dt(rng, start, end):
    return start + timedelta(seconds=rng.randint(0, int((end - start).total_seconds())))


def b64ish(rng, n=43):
    alphabet = string.ascii_letters + string.digits + "+/"
    return "".join(rng.choice(alphabet) for _ in range(n)) + "="


def proctitle_hex(*parts):
    raw = b"\x00".join(p.encode() for p in parts).ljust(64, b"\x00")
    return raw.hex().rstrip("0") or "00"


def audit_lines(dt, serial, *, comm, exe, pid, ppid, auid, uid, cwd, name,
                proctitle, syscall=257, success="yes", exit_val=3,
                tty="(none)", ses=1, inode=131465, dev="08:01",
                mode="0100644", ouid=0, ogid=0, rdev="00:00",
                nametype="NORMAL", items=1, key=None):
    """真实 auditd 单次系统调用的多行同 serial 记录组：SYSCALL + CWD + PATH + PROCTITLE。"""
    head = f"msg=audit({dt.timestamp():.3f}:{serial})"
    return [
        f"type=SYSCALL {head}: arch=c000003e syscall={syscall} success={success} "
        f"exit={exit_val} a0=ffffffffffffff9c a1=55f8b2c14a80 a2=0 a3=0 "
        f"items={items} ppid={ppid} pid={pid} auid={auid} uid={uid} "
        f"gid={uid} euid={uid} suid={uid} fsuid={uid} "
        f"egid={uid} sgid={uid} fsgid={uid} tty={tty} ses={ses} "
        f"comm=\"{comm}\" exe=\"{exe}\" key={key or '(null)'}",
        f"type=CWD {head}: cwd=\"{cwd}\"",
        f"type=PATH {head}: item=0 name=\"{name}\" inode={inode} dev={dev} "
        f"mode={mode} ouid={ouid} ogid={ogid} rdev={rdev} nametype={nametype} "
        f"cap_fp=0 cap_fi=0 cap_fe=0 cap_fver=0 cap_frootid=0",
        f"type=PROCTITLE {head}: proctitle={proctitle}",
    ]


class TextLog:
    def __init__(self):
        self.items = []

    def add(self, dt, *lines):
        self.items.append((dt, len(self.items), list(lines)))

    def count(self):
        return sum(len(v) for _, _, v in self.items)

    def fill(self, rng, start, end, target, maker):
        while self.count() < target:
            dt, lines = maker(rng, start, end)
            self.add(dt, *lines)

    def render(self):
        return [ln for _, _, v in sorted(self.items, key=lambda x: (x[0], x[1])) for ln in v]


class AuditLog:
    def __init__(self):
        self.items = []

    def group(self, dt, **kw):
        self.items.append((dt, len(self.items), ("group", kw)))

    def single(self, dt, fmt):
        self.items.append((dt, len(self.items), ("single", fmt)))

    def count(self):
        return sum(4 if kind == "group" else 1
                   for _, _, (kind, _) in self.items)

    def fill(self, rng, start, end, target, group_maker, single_fmt):
        while self.count() < target:
            if target - self.count() >= 4:
                dt, kw = group_maker(rng, start, end)
                self.group(dt, **kw)
            else:
                self.single(rand_dt(rng, start, end), single_fmt)

    def render(self, serial0=8000):
        lines, ser = [], serial0
        for dt, _, (kind, payload) in sorted(self.items, key=lambda x: (x[0], x[1])):
            if kind == "group":
                lines.extend(audit_lines(dt, ser, **payload))
            else:
                lines.append(payload.format(dt=dt.timestamp(), ser=ser))
            ser += 1
        return lines


# ---------------------------------------------------------------- 噪声模板池

AUDIT_NOISE = [
    # (comm, exe, cwd, name, mode, ouid, proctitle parts)
    ("cat", "/usr/bin/cat", "/root", "/etc/passwd", "0100644", 0, ("cat", "/etc/passwd")),
    ("bash", "/usr/bin/bash", "/home/dev", "/home/dev/.bashrc", "0100644", 1001,
     ("-bash",)),
    ("gzip", "/usr/bin/gzip", "/", "/var/log/syslog.1", "010640", 0,
     ("gzip", "-9", "/var/log/syslog.1")),
    ("dpkg", "/usr/bin/dpkg", "/", "/var/lib/dpkg/status", "0100644", 0,
     ("dpkg", "--configure", "-a")),
    ("python3.10", "/usr/bin/python3.10", "/srv/app", "/etc/app/config.yaml",
     "0100640", 0, ("python3", "/srv/app/worker.py")),
    ("nano", "/usr/bin/nano", "/home/ops", "/etc/hosts", "0100644", 0,
     ("nano", "/etc/hosts")),
]


def audit_noise_group(rng, start, end):
    comm, exe, cwd, name, mode, ouid, pt = AUDIT_NOISE[rng.randrange(len(AUDIT_NOISE))]
    return rand_dt(rng, start, end), dict(
        comm=comm, exe=exe, pid=rng.randint(2000, 32000), ppid=1,
        auid=ouid if ouid else 4294967295, uid=ouid, cwd=cwd, name=name,
        proctitle=proctitle_hex(*pt), inode=rng.randint(655360, 2621440),
        mode=mode, ouid=ouid, ogid=ouid,
        tty="(none)" if rng.random() < 0.7 else f"pts/{rng.randrange(2)}",
        ses=rng.randint(1, 60))


def auth_noise(rng, start, end, users, login_ips):
    dt = rand_dt(rng, start, end)
    pid = rng.randint(900, 32000)
    r = rng.random()
    u = rng.choice(users)
    ip = rng.choice(login_ips)
    if r < 0.24:
        return dt, [syslog_line(dt, "sshd", f"Accepted publickey for {u} from {ip} "
                      f"port {rng.randint(40000, 65535)} ssh2: ED25519 SHA256:{b64ish(rng)}", pid)]
    if r < 0.34:
        return dt, [syslog_line(dt, "sshd", f"Connection closed by {ip} port "
                      f"{rng.randint(40000, 65535)} [preauth]", pid)]
    if r < 0.44:
        return dt, [syslog_line(dt, "sshd", f"Disconnected from user {u} {ip} "
                      f"port {rng.randint(40000, 65535)}", pid)]
    if r < 0.54:
        return dt, [syslog_line(dt, "systemd-logind", f"New session {rng.randint(1, 90)} of user {u}.", 842)]
    if r < 0.60:
        return dt, [syslog_line(dt, "systemd-logind", f"Removed session {rng.randint(1, 90)}.", 842)]
    if r < 0.72:
        cpid = rng.randint(900, 32000)
        return dt, [
            syslog_line(dt, "CRON", f"pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)", cpid),
            syslog_line(dt + timedelta(seconds=rng.randint(1, 4)), "CRON",
                        "pam_unix(cron:session): session closed for user root(uid=0)", cpid),
        ]
    if r < 0.86:
        cmd = rng.choice([
            "/usr/bin/journalctl -u nginx",
            "/usr/bin/systemctl restart postgresql",
            "/usr/bin/tail -n 200 /var/log/syslog",
            "/usr/sbin/logrotate /etc/logrotate.d/rsyslog",
        ])
        return dt, [syslog_line(dt, "sudo", f"{u:>6} : TTY=pts/{rng.randrange(2)} ; "
                      f"PWD=/home/{u} ; USER=root ; COMMAND={cmd}")]
    return dt, [syslog_line(dt, "su", f"pam_unix(su:session): session opened for user "
                  f"root(uid=0) by {u}(uid=100{rng.randrange(1, 4)})")]


def syslog_noise(rng, start, end):
    dt = rand_dt(rng, start, end)
    r = rng.random()
    if r < 0.28:
        cmd = rng.choice([
            "cd / && run-parts --report /etc/cron.hourly",
            "/usr/sbin/logrotate /etc/logrotate.conf",
            "backup-run --volume /srv/backup --quiet",
            "fstrim -v /",
            "/usr/lib/php/sessionclean",
        ])
        return dt, [syslog_line(dt, "CRON", f"(root) CMD ({cmd})", rng.randint(2000, 32000))]
    if r < 0.44:
        unit = rng.choice(["logrotate.service", "apt-daily.service", "fwupd-refresh.service",
                           "e2scrub_all.service", "man-db.service"])
        return dt, [syslog_line(dt, "systemd", f"Started {unit} - {unit.split('.')[0]} timer run.", 1)]
    if r < 0.55:
        return dt, [syslog_line(dt, "systemd", "Starting Daily apt download activities...", 1)]
    if r < 0.63:
        return dt, [syslog_line(dt, "snapd", "storehelpers.go:733: cannot refresh "
                      f"\"snap-{rng.randrange(100)}\": no updates available", 833)]
    if r < 0.72:
        return dt, [syslog_line(dt, "NetworkManager", f"<info> device (ens33): DHCPv4 lease "
                      f"renewed: 10.0.0.{rng.randint(20, 250)}", 612)]
    if r < 0.80:
        return dt, [syslog_line(dt, "systemd-timesyncd", "Contacted time server "
                      f"91.189.91.{rng.choice([157, 158])}:123 (ntp.ubuntu.com).", 701)]
    if r < 0.88:
        return dt, [syslog_line(dt, "kernel", f"audit: rate limit exceeded "
                      f"({rng.randint(100, 999)} events)", None)]
    return dt, [syslog_line(dt, rng.choice(["dbus-daemon", "rsyslogd", "polkitd"]),
                 rng.choice(["Lost connection to client (uid=1000)",
                             "action 'resume' begin",
                             "Initializing engine..."]), rng.randint(400, 1200))]


# ---------------------------------------------------------------- 场景 1：爆破入侵

ALICE_DOCS = [
    "contract_northpeak_2026.pdf",
    "Q3_financial_report.xlsx",
    "salary_details_2025.csv",
    "client_database.csv",
    "personal_diary_2026.txt",
    "tax_return_2025.pdf",
]


def gen_intrusion(rng):
    start, end = T(2026, 12, 1, 0, 5), T(2026, 12, 1, 5, 55)
    auth, sysl, aud = TextLog(), TextLog(), AuditLog()

    t0 = T(2026, 12, 1, 2, 14, 3)
    for i in range(12):  # 2 分钟内 12 次爆破失败
        dt = t0 + timedelta(seconds=i * 9 + rng.randint(0, 3))
        pid, port = 5201 + i, 41000 + i * 137 + rng.randint(0, 90)
        auth.add(dt, syslog_line(dt, "sshd",
                   f"Failed password for alice from {ATTACKER_IP} port {port} ssh2", pid))
        auth.add(dt + timedelta(seconds=1), syslog_line(dt + timedelta(seconds=1), "sshd",
                   f"Connection closed by authenticating user alice {ATTACKER_IP} port {port} [preauth]", pid))

    dt = T(2026, 12, 1, 2, 16, 2)  # 第 13 次登录成功
    auth.add(dt,
             syslog_line(dt, "sshd", f"Accepted password for alice from {ATTACKER_IP} "
                         f"port 54321 ssh2", 5238),
             syslog_line(dt + timedelta(seconds=1), "sshd",
                         "pam_unix(sshd:session): session opened for user alice(uid=1000) by (uid=0)", 5238),
             syslog_line(dt + timedelta(seconds=1), "systemd-logind", "New session 47 of user alice.", 842))

    dt = T(2026, 12, 1, 2, 16, 41)  # sudo 提权读 shadow
    auth.add(dt,
             syslog_line(dt, "sudo", "  alice : TTY=pts/0 ; PWD=/home/alice ; "
                         "USER=root ; COMMAND=/usr/bin/cat /etc/shadow"),
             syslog_line(dt + timedelta(seconds=1), "sudo",
                         "pam_unix(sudo:session): session opened for user root(uid=0) by alice(uid=1000)"))

    dt = T(2026, 12, 1, 2, 17, 5)  # bash 中 execve 拉起 python3
    aud.group(dt, comm="bash", exe="/usr/bin/bash", pid=5277, ppid=5276,
              auid=1000, uid=0, cwd="/home/alice", name="/usr/bin/python3.10",
              syscall=59, exit_val=0, tty="pts/0", ses=47, dev="00:00",
              mode="0100755", nametype="NORMAL",
              proctitle=proctitle_hex("python3", "-c", "harvest.py"),
              inode=393218)
    reads = [("/home/alice/.ssh/id_rsa", "0100600", 1000)]
    reads += [(f"/home/alice/Documents/{f}", "0100600", 1000) for f in ALICE_DOCS]
    for j, (path, mode, ouid) in enumerate(reads):
        aud.group(T(2026, 12, 1, 2, 17, 6) + timedelta(seconds=j * 5 + rng.randint(0, 2)),
                  comm="python3", exe="/usr/bin/python3.10", pid=5277, ppid=5276,
                  auid=1000, uid=0, cwd="/home/alice", name=path,
                  syscall=257, success="yes", tty="pts/0", ses=47,
                  mode=mode, ouid=ouid, ogid=ouid,
                  inode=rng.randint(131072, 139999),
                  proctitle=proctitle_hex("python3", "-c", "harvest.py"))

    sysl.add(T(2026, 12, 1, 2, 16, 3),
             syslog_line(T(2026, 12, 1, 2, 16, 3), "systemd", "Created slice user-1000.slice - User Slice of UID 1000.", 1))

    auth.fill(rng, start, end, 190, lambda *a: auth_noise(*a, ["dev", "ops", "bob", "carol"],
            ["10.0.0.11", "10.0.0.12", "10.0.0.30", "192.168.1.20"]))
    sysl.fill(rng, start, end, 150, syslog_noise)
    aud.fill(rng, start, end, 110, audit_noise_group,
             "type=SERVICE_START msg=audit({dt:.3f}:{ser}): pid=1 uid=0 auid=4294967295 "
             "ses=4294967295 msg='unit=logrotate comm=\"systemd\" exe=\"/lib/systemd/systemd\" "
             "hostname=? addr=? terminal=? res=success'")
    return {"auth.log": auth.render(), "syslog": sysl.render(), "audit.log": aud.render()}


# ---------------------------------------------------------------- 场景 2：隐蔽隐私窃取

def gen_stealth(rng):
    start, end = T(2026, 12, 2, 0, 5), T(2026, 12, 2, 4, 55)
    auth, sysl, aud = TextLog(), TextLog(), AuditLog()

    dt = T(2026, 12, 2, 2, 30, 1)
    auth.add(dt,
             syslog_line(dt, "CRON", "pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)", 9137),
             syslog_line(dt + timedelta(seconds=2), "CRON",
                         "pam_unix(cron:session): session closed for user root(uid=0)", 9137))
    sysl.add(dt,
             syslog_line(dt, "CRON", "(root) CMD (/usr/local/bin/media-syncd --daemon --quiet)", 9138),
             syslog_line(dt + timedelta(seconds=1), "media-syncd", "sync engine initialised (pid 9142)", 9142),
             syslog_line(T(2026, 12, 2, 2, 30, 40), "media-syncd", "capture session started: /dev/video0", 9142))

    aud.group(dt, comm="sh", exe="/usr/bin/sh", pid=9142, ppid=9138,
              auid=0, uid=0, cwd="/", name="/usr/local/bin/media-syncd",
              syscall=59, exit_val=0, ses=1, tty="(none)", dev="08:01",
              mode="0100755", nametype="NORMAL",
              proctitle=proctitle_hex("/bin/sh", "-c", "/usr/local/bin/media-syncd --daemon --quiet"),
              inode=786433)
    stealth_reads = [
        ("/home/bob/.config/google-chrome/Default/Login Data", "0100600", 1001,
         "/home/bob", T(2026, 12, 2, 2, 30, 12)),
        ("/dev/video0", "0100660", 0, "/", T(2026, 12, 2, 2, 30, 38)),
        ("/dev/snd/pcmC0D0c", "0100660", 0, "/", T(2026, 12, 2, 2, 30, 55)),
    ]
    for path, mode, ouid, cwd, t in stealth_reads:
        aud.group(t, comm="media-syncd", exe="/usr/local/bin/media-syncd", pid=9142,
                  ppid=9141, auid=0, uid=0, cwd=cwd, name=path, syscall=257,
                  success="yes", tty="(none)", ses=1, mode=mode, ouid=ouid, ogid=ouid,
                  dev="00:0d" if path.startswith("/dev") else "08:01",
                  rdev="81:00" if path == "/dev/video0" else ("8d:10" if "pcm" in path else "00:00"),
                  inode=rng.randint(655360, 1500000),
                  proctitle=proctitle_hex("media-syncd", "--daemon", "--quiet"))

    auth.fill(rng, start, end, 90, lambda *a: auth_noise(*a, ["bob", "dev", "ops"],
            ["10.0.0.11", "192.168.1.31"]))
    sysl.fill(rng, start, end, 130, syslog_noise)
    aud.fill(rng, start, end, 100, audit_noise_group,
             "type=SERVICE_START msg=audit({dt:.3f}:{ser}): pid=1 uid=0 auid=4294967295 "
             "ses=4294967295 msg='unit=fwupd comm=\"systemd\" exe=\"/lib/systemd/systemd\" "
             "hostname=? addr=? terminal=? res=success'")
    return {"auth.log": auth.render(), "syslog": sysl.render(), "audit.log": aud.render()}


# ---------------------------------------------------------------- 场景 3：正常基线

def gen_baseline(rng):
    start, end = T(2026, 12, 3, 6, 0), T(2026, 12, 3, 23, 0)
    auth, sysl, aud = TextLog(), TextLog(), AuditLog()

    dt = T(2026, 12, 3, 8, 11, 22)  # 零散输错 1（间隔很远，未达阈值）
    auth.add(dt, syslog_line(dt, "sshd", f"Failed password for dave from 192.168.1.50 "
                 f"port 51233 ssh2", 11201))
    auth.add(T(2026, 12, 3, 8, 11, 40), syslog_line(T(2026, 12, 3, 8, 11, 40), "sshd",
               f"Accepted publickey for dave from 192.168.1.50 port 51233 ssh2: "
               f"ED25519 SHA256:{b64ish(rng)}", 11201))
    auth.add(T(2026, 12, 3, 22, 47, 3), syslog_line(T(2026, 12, 3, 22, 47, 3), "sshd",
               f"Failed password for dave from 192.168.1.50 port 52011 ssh2", 11780))

    dt = T(2026, 12, 3, 9, 2, 10)  # 普通 sudo 运维
    auth.add(dt,
             syslog_line(dt, "sudo", "   dave : TTY=pts/0 ; PWD=/home/dave ; "
                         "USER=root ; COMMAND=/usr/bin/apt update"),
             syslog_line(dt + timedelta(seconds=1), "sudo",
                         "pam_unix(sudo:session): session opened for user root(uid=0) by dave(uid=1002)"))

    dt = T(2026, 12, 3, 7, 55, 1)  # sshd 自身读取主机密钥（白名单验证）
    for key in ("ssh_host_ed25519_key", "ssh_host_rsa_key"):
        aud.group(dt, comm="sshd", exe="/usr/sbin/sshd", pid=600, ppid=1,
                  auid=4294967295, uid=0, cwd="/", name=f"/etc/ssh/{key}",
                  syscall=257, success="yes", tty="(none)", ses=4294967295,
                  mode="0100600", inode=262190, proctitle=proctitle_hex("/usr/sbin/sshd", "-D"))
        dt = dt + timedelta(seconds=1)

    sysl.add(T(2026, 12, 3, 9, 2, 11), syslog_line(T(2026, 12, 3, 9, 2, 11), "unattended-upgrades",
               "Starting unattended upgrades script", 1345))

    auth.fill(rng, start, end, 100, lambda *a: auth_noise(*a, ["alice", "bob", "dave", "ops"],
            ["10.0.0.11", "192.168.1.50", "192.168.1.62"]))
    sysl.fill(rng, start, end, 120, syslog_noise)
    aud.fill(rng, start, end, 80, audit_noise_group,
             "type=USER_AUTH msg=audit({dt:.3f}:{ser}): pid=1 uid=0 auid=4294967295 "
             "ses=4294967295 msg='op=PAM:session_open grantors=pam_keyinit,pam_limits "
             "exe=\"/usr/lib/openssh/ssh-session-cleanup\" hostname=? addr=? terminal=? res=success'")
    return {"auth.log": auth.render(), "syslog": sysl.render(), "audit.log": aud.render()}


# ---------------------------------------------------------------- 场景包定义

SCENARIOS = [
    ("scenario_intrusion_privacy", gen_intrusion, {
        "title": "SSH 暴力破解入侵与隐私文件批量窃取",
        "description": (f"外部 IP {ATTACKER_IP} 在 2 分钟内对 alice 发起 12 次 SSH 爆破失败，"
                        "第 13 次登录成功；随后 sudo cat /etc/shadow 提权探查，并以 python3 "
                        "批量读取 /home/alice/.ssh/id_rsa 与 Documents 下 6 份私有文档"
                        "（auditd 多行同 serial 记录）。"),
        "expected_alerts": ["SEC-001", "SEC-002", "SEC-003", "PRIV-001", "PRIV-002", "PRIV-004"],
        "expected_incidents": 1,
    }),
    ("scenario_stealth_privacy", gen_stealth, {
        "title": "异常 cron 拉起伪装进程的静默隐私侵犯",
        "description": ("凌晨 02:30 异常 cron 拉起伪装守护进程 media-syncd，静默读取 "
                        "/home/bob/.config/google-chrome/Default/Login Data 窃取凭证，"
                        "并访问 /dev/video0 摄像头与 /dev/snd/pcmC0D0c 音频采集设备。"),
        "expected_alerts": ["SEC-005", "PRIV-001", "PRIV-003", "PRIV-005"],
        "expected_incidents": 1,
    }),
    ("scenario_normal_baseline", gen_baseline, {
        "title": "正常运维基线（零误报验证）",
        "description": ("正常 sshd 密钥登录、普通 sudo apt update、sshd 读取主机密钥（白名单"
                        "排除）、仅 2 次间隔数小时的零散输错密码（未达爆破阈值），"
                        "预期不产生任何安全或隐私告警。"),
        "expected_alerts": [],
        "expected_incidents": 0,
    }),
]


def main():
    parser = argparse.ArgumentParser(description="LogSentinel 仿真日志场景包生成器")
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--output", type=Path,
                        default=Path(__file__).resolve().parent / "scenarios")
    args = parser.parse_args()

    for scenario_id, builder, meta in SCENARIOS:
        rng = random.Random(args.seed)
        files = builder(rng)
        out_dir = args.output / scenario_id
        out_dir.mkdir(parents=True, exist_ok=True)
        for name, lines in files.items():
            (out_dir / name).write_text("\n".join(lines) + "\n", encoding="utf-8")
        manifest = {
            "scenario_id": scenario_id,
            "title": meta["title"],
            "description": meta["description"],
            "expected_alerts": meta["expected_alerts"],
            "expected_incidents": meta["expected_incidents"],
            "line_counts": {**{k: len(v) for k, v in files.items()},
                            "total": sum(len(v) for v in files.values())},
        }
        (out_dir / "manifest.json").write_text(
            json.dumps(manifest, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        print(f"[ok] {scenario_id}: "
              + " ".join(f"{k}={v}" for k, v in manifest["line_counts"].items()))


if __name__ == "__main__":
    main()
