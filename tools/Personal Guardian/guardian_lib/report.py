"""HTML report: one self-contained page, dark cyan / blue / black, opens in any browser."""
import html
import json
from pathlib import Path

COL = {"high": "#FF5C6C", "medium": "#FFC857", "low": "#7FA3D9", "info": "#5C7AA8"}
CHECK = {"secrets": "Keys and secrets", "network": "Ways in from the network", "persistence": "Startup items",
         "apps": "Software under active attack", "settings": "Security settings"}


def write(result, path: Path) -> Path:
    s, fs = result["summary"], result["findings"]
    e = html.escape
    counts = "".join(f'<div class="k"><b style="color:{COL[k]}">{v}</b><span>{k}</span></div>' for k, v in s["counts"].items())
    rows = "".join(
        f'<tr><td><span class="sev" style="background:{COL[f["severity"]]}">{e(f["severity"])}</span></td>'
        f'<td>{e(CHECK.get(f["check"], f["check"]))}</td><td><b>{e(f["title"])}</b>'
        f'<div class="ev">{e(json.dumps(f["evidence"])[:260])}</div></td>'
        f'<td>{e(f["proposed_fix"])}<div class="nr">not run · needs your yes</div></td></tr>' for f in fs)
    warn = "" if s.get("tested", True) else '<div class="warn">This operating system is supported but not yet tested in v0.2: treat results as a preview.</div>'
    page = f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Personal Guardian report</title><style>
:root{{color-scheme:dark}}body{{margin:0;background:#04070D;color:#DCE8FF;font:15px/1.45 -apple-system,BlinkMacSystemFont,"Segoe UI",Helvetica,Arial,sans-serif}}
.wrap{{max-width:1100px;margin:0 auto;padding:28px 16px}}h1{{margin:0;font-size:26px;color:#fff}}h1 span{{color:#00D2FF}}
.sub{{color:#7FA3D9;margin:6px 0 20px}}.ks{{display:flex;gap:12px;flex-wrap:wrap;margin-bottom:18px}}
.k{{background:#0B1730;border:1px solid #16305C;border-radius:10px;padding:10px 16px;min-width:90px}}.k b{{display:block;font-size:26px}}.k span{{color:#7FA3D9;font-size:12px;text-transform:uppercase}}
table{{width:100%;border-collapse:collapse;background:#0B1730;border:1px solid #16305C;border-radius:10px;overflow:hidden}}
th{{text-align:left;font-size:12px;text-transform:uppercase;color:#7FE7FF;background:#071325;padding:10px}}td{{padding:10px;border-top:1px solid #16305C;vertical-align:top}}
.sev{{color:#04070D;font-weight:800;font-size:11px;padding:2px 8px;border-radius:5px;text-transform:uppercase}}
.ev{{color:#8DA4CC;font:12px ui-monospace,Menlo,Consolas,monospace;margin-top:4px;word-break:break-all}}.nr{{color:#5C7AA8;font-size:12px;margin-top:4px}}
.warn{{background:#2A2210;border:1px solid #FFC857;color:#FFE3A3;padding:10px 14px;border-radius:8px;margin-bottom:14px}}
.foot{{color:#5C7AA8;font-size:12px;margin-top:16px}}@media(max-width:700px){{td:nth-child(2),th:nth-child(2){{display:none}}}}
</style></head><body><div class="wrap"><h1>Personal <span>Guardian</span></h1>
<div class="sub">{e(s["os"])} · {e(s["at"])} · {e(s["intel"])}{" · intel age " + str(s["intel_age_days"]) + " days" if s["intel_age_days"] is not None else ""} · {s["files_scanned"]} files checked for secrets</div>
{warn}<div class="ks">{counts}</div>
<table><tr><th>Severity</th><th>Area</th><th>Finding</th><th>Proposed fix</th></tr>{rows}</table>
<div class="foot">Read-only check. Nothing was changed and nothing left this machine except downloading public threat intel. Secrets are shown masked. Every run is sealed in a signed audit log (run <code>verify</code>).</div>
</div></body></html>"""
    path.write_text(page)
    return path
