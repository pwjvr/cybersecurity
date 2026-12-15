"""Linux specifics. Checks that need tools or rights the machine does not have report "could not check", never "fine"."""
import re
from pathlib import Path

from .core import HOME, finding, have, run

KNOWN = {"avahi-daemon": "Local network discovery (mDNS)", "cupsd": "Printing service"}


def settings():
    out = []
    if have("lsblk"):
        if "crypt" not in run(["lsblk", "-o", "TYPE"]):
            out.append(finding("settings", "high", "No encrypted disk found (LUKS)", "lsblk shows no crypt device",
                               "Use full-disk encryption (LUKS) on laptops; on servers follow your platform's guidance"))
    else:
        out.append(finding("settings", "info", "Could not check disk encryption (lsblk not available)", {}, "-", rung=1))
    fw = run(["ufw", "status"]) if have("ufw") else (run(["firewall-cmd", "--state"]) if have("firewall-cmd") else "")
    if not fw:
        out.append(finding("settings", "info", "Could not check the firewall (ufw/firewalld not found or needs root)", {}, "-", rung=1))
    elif "inactive" in fw or "not running" in fw:
        out.append(finding("settings", "medium", "Firewall is off", fw[:80], "sudo ufw enable (you run it)"))
    auto = Path("/etc/apt/apt.conf.d/20auto-upgrades")
    if Path("/etc/debian_version").exists() and not (auto.exists() and '"1"' in auto.read_text(errors="ignore")):
        out.append(finding("settings", "medium", "Automatic security updates are not configured",
                           str(auto), "sudo apt install unattended-upgrades && sudo dpkg-reconfigure unattended-upgrades"))
    return out


def startup_items():
    items = {}
    for d, pat in ((HOME / ".config/autostart", "*.desktop"), (HOME / ".config/systemd/user", "*.service"),
                   (Path("/etc/systemd/system"), "*.service"), (Path("/etc/cron.d"), "*")):
        for p in sorted(d.glob(pat)) if d.exists() else []:
            items[str(p)] = p.name
    for i, line in enumerate(l for l in run(["crontab", "-l"]).splitlines() if l.strip() and not l.startswith("#")):
        items[f"crontab:{i}"] = line[:120]
    return items


def installed():
    if have("dpkg-query"):
        rows = run(["dpkg-query", "-W", "-f=${Package} ${Version}\n"], timeout=60).splitlines()
    elif have("rpm"):
        rows = run(["rpm", "-qa", "--qf", "%{NAME} %{VERSION}\n"], timeout=60).splitlines()
    else:
        rows = []
    return [tuple(r.split(" ", 1)) for r in rows if " " in r]


def listeners():
    if not have("ss"):
        return None                                  # could not check, which is not the same as "nothing open"
    out = []
    for line in run(["ss", "-ltnpH"]).splitlines():
        p = line.split()
        if len(p) >= 4:
            m = re.search(r'\(\("([^"]+)",pid=(\d+)', line)
            out.append((m.group(1) if m else "?", m.group(2) if m else "?", p[3]))
    return out


def secret_locations():
    return [HOME / "Downloads", HOME / "Desktop", HOME / "Documents"], [HOME / ".bash_history", HOME / ".zsh_history"]
