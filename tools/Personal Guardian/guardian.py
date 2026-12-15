"""Personal Guardian: protects you on your own computer (macOS, Linux, Windows).

    python3 guardian.py scan            # check, print findings, write an HTML report and open it
    python3 guardian.py scan --json     # machine-readable
    python3 guardian.py scan --no-open  # write the report without opening a browser
    python3 guardian.py baseline        # accept today's startup items as known
    python3 guardian.py verify          # verify the audit log entries on disk
    python3 guardian.py refresh         # refresh threat intel only

Read-only. Proposes fixes; never runs them. Nothing leaves the machine except downloading public threat intel.
"""
import json
import sys
import webbrowser
from datetime import datetime, timezone

from guardian_lib import core, report

VERSION = "0.2.0"


def platform_module():
    name = core.os_name()
    if name == "macOS":
        from guardian_lib import plat_mac as p
    elif name == "Windows":
        from guardian_lib import plat_win as p
    else:
        from guardian_lib import plat_linux as p
    return name, p


def scan(argv):
    osn, p = platform_module()
    note = core.refresh()
    kev, age = core.intel()
    dirs, hist = p.secret_locations()
    secrets_found, nfiles = core.check_secrets(dirs, hist)
    fs = (p.settings() + core.check_persistence(p.startup_items()) + secrets_found
          + core.check_apps(p.installed(), kev) + core.check_listening(p.listeners(), getattr(p, "KNOWN", {})))
    fs.sort(key=lambda f: core.SEV[f["severity"]])
    summary = {"at": datetime.now(timezone.utc).isoformat(timespec="seconds"), "os": osn, "version": VERSION,
               "intel": note, "intel_age_days": age, "files_scanned": nfiles,
               "counts": {s: sum(f["severity"] == s for f in fs) for s in core.SEV},
               "tested": osn != "Windows"}
    core.audit("scan", {"summary": summary, "findings": [{k: f[k] for k in ("check", "severity", "title")} for f in fs]})
    result = {"summary": summary, "findings": fs}
    (core.state_dir() / "last-scan.json").write_text(json.dumps(result, indent=1))
    if "--json" in argv:
        print(json.dumps(result, indent=1))
        return 0
    path = report.write(result, core.state_dir() / "report.html")
    print(f"Personal Guardian {VERSION} · {osn} · {note}" + (f" (age {age} d)" if age is not None else ""))
    print(f"{nfiles} files checked · " + " · ".join(f"{k} {v}" for k, v in summary["counts"].items()))
    for f in fs:
        if f["severity"] in ("high", "medium"):
            print(f"[{f['severity'].upper()}] {f['title']}  →  {f['proposed_fix']}  (not run)")
    print(f"\nReport: {path}")
    if "--no-open" not in argv:
        webbrowser.open(path.as_uri())
    return 0


def main(argv):
    cmd = argv[1] if len(argv) > 1 else "scan"
    if cmd == "scan":
        return scan(argv)
    if cmd == "refresh":
        print(core.refresh()); core.audit("refresh", {}); return 0
    if cmd == "baseline":
        _, p = platform_module()
        items = p.startup_items()
        (core.state_dir() / "baseline.json").write_text(json.dumps(items, indent=1))
        core.audit("baseline", {"count": len(items)}); print(f"baseline: {len(items)} startup items accepted"); return 0
    if cmd == "verify":
        print(json.dumps(core.verify())); return 0
    if cmd in ("--version", "version"):
        print(VERSION); return 0
    if cmd in ("--help", "-h"):
        print(__doc__)
        return 0
    print(__doc__); return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
