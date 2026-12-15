"""Intel sources for the Personal Guardian knowledge base.

Structured feeds are pulled as data (CISA KEV, NIST NVD, MITRE ATLAS releases). Standards and guidance pages
(OWASP, Cloud Security Alliance, NIST CSRC) are not feeds: each page is fingerprinted, and when it changes the
change is written to kb/proposals.md for the owner to review. Nothing is adopted as a rule without approval.
Every source reports ok or failed; a failed source is never silently treated as "nothing new".
"""
from __future__ import annotations

import hashlib
import json
import re
import time
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

KB = Path.home() / ".personal-guardian" / "kb"
UA = {"User-Agent": "personal-guardian/0.1 (local security check)"}

FEEDS = {
    "CISA KEV": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "NIST NVD (critical, last 7 days)": None,            # built at run time with dates
    "MITRE ATLAS (latest release)": "https://api.github.com/repos/mitre-atlas/atlas-data/releases/latest",
}
WATCHED_PAGES = {
    "OWASP Top 10": "https://owasp.org/Top10/",
    "OWASP Top 10 for LLM Applications": "https://genai.owasp.org/llm-top-10/",
    "OWASP Agentic AI security": "https://genai.owasp.org/initiatives/agentic-security-initiative/",
    "Cloud Security Alliance research": "https://cloudsecurityalliance.org/research/",
    "NIST Cybersecurity Framework": "https://www.nist.gov/cyberframework",
    "NIST CSRC news": "https://csrc.nist.gov/news",
}


def _get(url, timeout=25):
    req = urllib.request.Request(url, headers=UA)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def _nvd_url():
    end = datetime.now(timezone.utc)
    start = end - timedelta(days=7)
    f = "%Y-%m-%dT%H:%M:%S.000Z"
    return ("https://services.nvd.nist.gov/rest/json/cves/2.0?cvssV3Severity=CRITICAL&resultsPerPage=200"
            f"&pubStartDate={start.strftime(f)}&pubEndDate={end.strftime(f)}")


def _fingerprint(html: bytes) -> str:
    text = re.sub(rb"<(script|style)[^>]*>.*?</\1>", b"", html, flags=re.S | re.I)
    text = re.sub(rb"<[^>]+>", b" ", text)
    text = re.sub(rb"\s+", b" ", text).strip()
    return hashlib.sha256(text).hexdigest()


def refresh_all(state: Path) -> list[dict]:
    KB.mkdir(parents=True, exist_ok=True)
    fp_file = state / "page_fingerprints.json"
    fps = json.loads(fp_file.read_text()) if fp_file.exists() else {}
    status, notes, proposals = [], [], []
    now = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime())

    # structured feeds
    try:
        kev = json.loads(_get(FEEDS["CISA KEV"]))["vulnerabilities"]
        recent = sorted((v for v in kev), key=lambda v: v.get("dateAdded", ""), reverse=True)[:10]
        status.append({"source": "CISA KEV", "ok": True, "detail": f"{len(kev)} exploited vulnerabilities"})
        notes.append("## CISA KEV: 10 most recently added\n" + "\n".join(
            f"- {v['dateAdded']} {v['cveID']} {v['vendorProject']} {v['product']}: {v['vulnerabilityName']}" for v in recent))
    except Exception as e:
        status.append({"source": "CISA KEV", "ok": False, "detail": type(e).__name__})
    try:
        nvd = json.loads(_get(_nvd_url()))
        items = nvd.get("vulnerabilities", [])
        status.append({"source": "NIST NVD", "ok": True, "detail": f"{nvd.get('totalResults', len(items))} critical CVEs published in 7 days"})
        notes.append("## NIST NVD: critical CVEs published in the last 7 days (first 15)\n" + "\n".join(
            f"- {i['cve']['id']}: {next((d['value'] for d in i['cve'].get('descriptions', []) if d.get('lang') == 'en'), '')[:140]}"
            for i in items[:15]))
    except Exception as e:
        status.append({"source": "NIST NVD", "ok": False, "detail": type(e).__name__})
    try:
        rel = json.loads(_get(FEEDS["MITRE ATLAS (latest release)"]))
        status.append({"source": "MITRE ATLAS", "ok": True, "detail": f"latest release {rel.get('tag_name')} ({rel.get('published_at', '')[:10]})"})
        if fps.get("atlas_tag") and fps["atlas_tag"] != rel.get("tag_name"):
            proposals.append(f"- {now} MITRE ATLAS moved {fps['atlas_tag']} → {rel.get('tag_name')}: review new AI attack techniques for checks")
        fps["atlas_tag"] = rel.get("tag_name")
    except Exception as e:
        status.append({"source": "MITRE ATLAS", "ok": False, "detail": type(e).__name__})

    # watched guidance pages: change detection only
    for name, url in WATCHED_PAGES.items():
        try:
            fp = _fingerprint(_get(url))
            prev = fps.get(url)
            changed = prev is not None and prev != fp
            status.append({"source": name, "ok": True, "detail": "changed since last check" if changed else ("first fingerprint" if prev is None else "unchanged")})
            if changed:
                proposals.append(f"- {now} {name} changed ({url}): review whether a check or explanation should change")
            fps[url] = fp
        except Exception as e:
            status.append({"source": name, "ok": False, "detail": type(e).__name__})

    fp_file.write_text(json.dumps(fps, indent=1))
    fp_file.chmod(0o600)
    ok = sum(s["ok"] for s in status)
    (KB / "intel.md").write_text(
        f"# Intel (auto-generated {now}; do not edit)\n\nSources reached: {ok} of {len(status)}\n\n"
        + "\n".join(f"- {'✓' if s['ok'] else '✗'} {s['source']}: {s['detail']}" for s in status) + "\n\n" + "\n\n".join(notes) + "\n")
    if proposals:
        pf = KB / "proposals.md"
        old = pf.read_text() if pf.exists() else "# Proposed knowledge updates (owner reviews; nothing here is active)\n\n"
        pf.write_text(old + "\n".join(proposals) + "\n")
    return status
