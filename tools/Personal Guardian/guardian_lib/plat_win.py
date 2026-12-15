"""Windows specifics. UNTESTED in v0.1: written to the documented command outputs, not yet run on a Windows machine.
Checks that need administrator rights report "could not check", never "fine"."""
import os
import re
from pathlib import Path

from .core import HOME, finding, run

KNOWN = {"svchost.exe": "Windows system service host", "System": "Windows kernel services"}


def settings():
    out = []
    bl = run(["manage-bde", "-status", "C:"])
    if not bl:
        out.append(finding("settings", "info", "Could not check BitLocker (needs administrator)", {}, "Run once as administrator to check", rung=1))
    elif "Protection On" not in bl:
        out.append(finding("settings", "high", "Disk encryption (BitLocker) is off on C:", "Protection Off",
                           "Settings → Privacy & security → Device encryption (or BitLocker) → On"))
    fw = run(["netsh", "advfirewall", "show", "allprofiles", "state"])
    if fw and re.search(r"State\s+OFF", fw, re.I):
        out.append(finding("settings", "high", "Windows Firewall is off for at least one profile", fw[:160],
                           "Windows Security → Firewall & network protection → turn on for every profile"))
    rt = run(["powershell", "-NoProfile", "-Command", "(Get-MpComputerStatus).RealTimeProtectionEnabled"])
    if rt.strip().lower() == "false":
        out.append(finding("settings", "high", "Microsoft Defender real-time protection is off", rt,
                           "Windows Security → Virus & threat protection → Real-time protection → On"))
    return out


def startup_items():
    items = {}
    for hive in (r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run", r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run"):
        for line in run(["reg", "query", hive]).splitlines():
            p = line.split(None, 2)
            if len(p) == 3 and p[1].startswith("REG_"):
                items[f"{hive}\\{p[0]}"] = p[2]
    sf = Path(os.environ.get("APPDATA", "")) / r"Microsoft\Windows\Start Menu\Programs\Startup"
    for p in sorted(sf.glob("*")) if sf.exists() else []:
        items[str(p)] = p.name
    for line in run(["schtasks", "/query", "/fo", "csv", "/nh"], timeout=60).splitlines():
        name = line.split('","')[0].strip('"')
        if name and not name.startswith("\\Microsoft\\"):
            items[f"task:{name}"] = name
    return items


def installed():
    apps = []
    try:
        import winreg
        for root, path in ((winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
                           (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
                           (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall")):
            try:
                k = winreg.OpenKey(root, path)
            except OSError:
                continue
            for i in range(winreg.QueryInfoKey(k)[0]):
                try:
                    sk = winreg.OpenKey(k, winreg.EnumKey(k, i))
                    name = winreg.QueryValueEx(sk, "DisplayName")[0]
                    try:
                        ver = winreg.QueryValueEx(sk, "DisplayVersion")[0]
                    except OSError:
                        ver = "?"
                    apps.append((name, ver))
                except OSError:
                    continue
    except ImportError:
        pass
    return apps


def listeners():
    names = {}
    for line in run(["tasklist", "/fo", "csv", "/nh"]).splitlines():
        p = [x.strip('"') for x in line.split('","')]
        if len(p) > 1:
            names[p[1]] = p[0]
    out = []
    for line in run(["netstat", "-ano", "-p", "TCP"]).splitlines():
        p = line.split()
        if len(p) >= 5 and p[3] == "LISTENING":
            out.append((names.get(p[4], "pid " + p[4]), p[4], p[1].replace("0.0.0.0:", "0.0.0.0:")))
    return out


def secret_locations():
    ps = Path(os.environ.get("APPDATA", "")) / r"Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt"
    return [HOME / "Downloads", HOME / "Desktop", HOME / "Documents"], [ps]
