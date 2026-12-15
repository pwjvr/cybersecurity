"""Personal Guardian core: portable checks, intel, findings, audit. Platform specifics live in plat_*.py."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import platform
import re
import secrets
import subprocess
import time
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

HOME = Path.home()
STATE = HOME / ".personal-guardian"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "Library", ".Trash", "AppData", ".cache"}
MAX_FILE, MAX_FILES = 1_000_000, 250_000
SEV = {"high": 0, "medium": 1, "low": 2, "info": 3}
SECRET_PATTERNS = {
    "Anthropic API key": r"sk-ant-[A-Za-z0-9_-]{20,}",
    "OpenAI API key": r"sk-(?:proj-)?[A-Za-z0-9]{32,}",
    "AWS access key": r"AKIA[0-9A-Z]{16}",
    "GitHub token": r"gh[pousr]_[A-Za-z0-9]{36,}",
    "GitLab token": r"glpat-[A-Za-z0-9_-]{20,}",
    "Slack token": r"xox[baprs]-[A-Za-z0-9-]{20,}",
    "Google API key": r"AIza[0-9A-Za-z_-]{35}",
    "Private key": r"-----BEGIN (?:RSA |EC |OPENSSH |)PRIVATE KEY-----\s*[A-Za-z0-9+/=\r\n]{120,}",
}
DOORS = {"22": "Remote Login (SSH)", "5900": "Screen sharing (VNC)", "3389": "Remote Desktop (RDP)", "445": "File sharing (SMB)",
         "23": "Telnet", "21": "FTP"}


def run(cmd, timeout=20):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout).stdout.strip()
    except Exception:
        return ""


def have(cmd):
    from shutil import which
    return which(cmd) is not None


def mask(s):
    return s[:6] + "…" + s[-3:] if len(s) > 12 else "…"


def finding(check, severity, title, evidence, fix, rung=2):
    return {"check": check, "severity": severity, "title": title, "evidence": evidence, "proposed_fix": fix, "rung": rung}


def state_dir():
    STATE.mkdir(mode=0o700, exist_ok=True)
    return STATE


# ---------- intel ----------
def refresh():
    st = state_dir()
    try:
        from . import intel_sources
        intel_sources.refresh_all(st)
    except Exception:
        pass
    try:
        with urllib.request.urlopen(urllib.request.Request(KEV_URL, headers={"User-Agent": "personal-guardian"}), timeout=20) as r:
            data = json.loads(r.read())
        (st / "kev.json").write_text(json.dumps({"fetched_at": int(time.time()), "kev": data}))
        return f"refreshed: {len(data.get('vulnerabilities', []))} exploited vulnerabilities (CISA KEV)"
    except Exception as e:
        return f"offline or refresh failed ({type(e).__name__}); using cached intel"


def intel():
    f = state_dir() / "kev.json"
    if not f.exists():
        return None, None
    d = json.loads(f.read_text())
    return d["kev"].get("vulnerabilities", []), round((time.time() - d["fetched_at"]) / 86400, 1)


# ---------- portable checks ----------
def check_secrets(scan_dirs, history_files):
    pats = {k: re.compile(v) for k, v in SECRET_PATTERNS.items()}
    files, out, seen, capped = list(history_files), [], 0, False
    for root in scan_dirs:
        for dp, dn, fn in os.walk(root):
            dn[:] = [d for d in dn if d not in SKIP_DIRS]
            files += [Path(dp) / f for f in fn]
            if len(files) > MAX_FILES:
                capped = True
                break
        if capped:
            break
    for p in files:
        try:
            if not p.is_file() or p.stat().st_size > MAX_FILE:
                continue
            text = p.read_text(errors="ignore")
        except Exception:
            continue
        seen += 1
        for name, rx in pats.items():
            m = rx.search(text)
            if not m or "EXAMPLE" in m.group(0) or (name == "Private key" and ".ssh" in p.parts):
                continue
            web = name == "Google API key" and any("_files" in x or "saved" in x.lower() for x in p.parts)
            logs = any(x in (".claude", "sessions") for x in p.parts) or p.suffix == ".jsonl"
            owner_only = name == "Private key" and os.name != "nt" and (p.stat().st_mode & 0o077) == 0
            sev = "low" if web else "medium" if owner_only else "high"
            why = (" (likely a public browser key inside a saved web page)" if web else
                   " (readable only by you; still: is it needed here?)" if owner_only else
                   " (inside an AI assistant's session logs)" if logs else "")
            out.append(finding("secrets", sev, f"{name} in a plain file{why}", {"file": str(p), "value": mask(m.group(0))},
                               "Check whether it is yours; if so rotate it, then remove it" if web else
                               "Rotate it at the provider, then remove it from this file (and history)"))
    if capped:
        out.append(finding("secrets", "info", f"Secrets scan stopped at {MAX_FILES:,} files: some files were not checked",
                           {"limit": MAX_FILES}, "Tidy large folders, or raise MAX_FILES", rung=1))
    return out, seen


def check_apps(installed, kev):
    if not kev:
        return [finding("apps", "info", "No exploited-vulnerability intel yet", {}, "Run `refresh` when online", rung=1)]
    cutoff = time.strftime("%Y-%m-%d", time.gmtime(time.time() - 90 * 86400))
    products = {}
    for v in kev:
        if v.get("dateAdded", "") >= cutoff and len(v.get("product", "")) > 3:
            products.setdefault(v["product"].lower(), []).append(v["cveID"])
    out = []
    for name, ver in installed:
        low = name.lower()
        for prod, cves in products.items():
            if prod == low or prod in low.split():
                out.append(finding("apps", "medium", f"{name} {ver} is a product with actively exploited flaws (last 90 days)",
                                   {"cves": sorted(set(cves))[:5], "note": "the list names products, not versions: check yours is fixed"},
                                   f"Update {name} to the latest version"))
    return out


def check_listening(listeners, known=None):
    if listeners is None:
        return [finding("network", "info", "Could not check open services (the listing tool is not available)", {},
                        "Install the system's network tools (for example iproute2) and run again", rung=1)]
    known, out, seen = known or {}, [], set()
    for proc, pid, addr in listeners:
        if (proc, addr) in seen:
            continue
        seen.add((proc, addr))
        port = addr.rsplit(":", 1)[-1]
        if not (addr.startswith("*:") or addr.startswith("0.0.0.0:") or addr.startswith("[::]:") or addr.startswith(":::")):
            continue
        if DOORS.get(port):
            out.append(finding("network", "high", f"{DOORS[port]} is open to the network", {"process": proc, "pid": pid, "listen": addr},
                               "Turn it off if you do not use it; otherwise restrict it to trusted addresses"))
        elif proc in known:
            out.append(finding("network", "low", f"{known[proc]} listens on the network ({addr})", {"process": proc, "pid": pid, "listen": addr},
                               "Fine on trusted networks; turn it off if you do not use it"))
        else:
            out.append(finding("network", "medium", f"{proc} accepts connections from the network on {addr}", {"process": proc, "pid": pid, "listen": addr},
                               "If it only needs this machine, bind it to 127.0.0.1 or stop it"))
    return out


def check_persistence(items):
    base = state_dir() / "baseline.json"
    if not base.exists():
        return [finding("persistence", "info", f"No baseline yet: {len(items)} startup items recorded as the starting point",
                        {"count": len(items)}, "Review them, then run `baseline`", rung=1)]
    known = json.loads(base.read_text())
    return [finding("persistence", "medium", "New startup item since the baseline", {"item": k, "runs": v},
                    "If you do not recognise it, disable and remove it") for k, v in items.items() if k not in known]


# ---------- audit ----------
def _key():
    k = state_dir() / "audit.key"
    if not k.exists():
        k.write_text(secrets.token_hex(32))
        try:
            k.chmod(0o600)
        except Exception:
            pass
    return k.read_text().strip().encode()


def audit(event, data):
    f, prev = state_dir() / "audit.jsonl", "0" * 64
    if f.exists():
        lines = f.read_text().splitlines()
        prev = json.loads(lines[-1])["hash"] if lines else prev
    entry = json.dumps({"ts": datetime.now(timezone.utc).isoformat(timespec="seconds"), "event": event, "data": data},
                       sort_keys=True, separators=(",", ":"))
    h = hashlib.sha256((prev + entry).encode()).hexdigest()
    with f.open("a") as fh:
        fh.write(json.dumps({"entry": entry, "prev": prev, "hash": h,
                             "sig": hmac.new(_key(), h.encode(), hashlib.sha256).hexdigest()}) + "\n")


def verify():
    f = state_dir() / "audit.jsonl"
    if not f.exists():
        return {"ok": True, "checked": 0}
    prev, n = "0" * 64, 0
    for n, line in enumerate(f.read_text().splitlines(), 1):
        r = json.loads(line)
        h = hashlib.sha256((prev + r["entry"]).encode()).hexdigest()
        sig = hmac.new(_key(), h.encode(), hashlib.sha256).hexdigest()
        if r["prev"] != prev or r["hash"] != h or not hmac.compare_digest(r["sig"], sig):
            return {"ok": False, "checked": n, "first_break_line": n}
        prev = h
    return {"ok": True, "checked": n}


def os_name():
    return {"Darwin": "macOS", "Windows": "Windows", "Linux": "Linux"}.get(platform.system(), platform.system())
