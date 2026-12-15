# Personal Guardian

Personal Guardian checks your computer, opens a plain-language report in your browser, and suggests fixes you can review and apply yourself. It runs on macOS, Linux, and Windows (preview) with Python 3.9 or later.

## Run a scan

Keep the Personal Guardian folder together. From the folder, run one of these commands.

| Platform | Command |
|---|---|
| macOS and Linux | `python3 guardian.py scan` |
| Windows | `py guardian.py scan` |

All commands use `guardian.py`. Use `scan --json` for machine-readable output or `scan --no-open` to write the HTML report without opening a browser. Use `baseline` after reviewing the startup items, `refresh` to fetch threat intelligence, and `verify` to check the integrity of the audit entries on disk.

## What it checks

| Area | What the scan looks for |
|---|---|
| Exposed credentials | Recognisable API keys, tokens and private keys in selected personal folders and shell history. Matched values are masked. |
| Network exposure | TCP services listening on all interfaces, including SSH, Remote Desktop and file sharing. |
| Startup items | New entries since the accepted baseline. Locations depend on the operating system. |
| Installed software | Product-name matches against entries added to CISA KEV in the last 90 days. Check the installed version for a matching product. |
| Security settings | FileVault, firewall, Gatekeeper, SIP and the automatic macOS update setting. On Linux, checks include LUKS, ufw or firewalld, and Debian-family automatic updates. On Windows, checks include BitLocker, firewall and Defender real-time protection. |

Findings, the HTML report, the startup baseline and the audit log live in `~/.personal-guardian/`. The scanner downloads public threat intelligence and reports the age of cached CISA data when available. Guidance updates are recorded for review. The audit log uses a local key and hash chain.

## Schedule a scan

- **macOS:** Copy `launchd/com.personal-guardian.daily.plist` to `~/Library/LaunchAgents/`, replace `GUARDIAN_SCRIPT` with the absolute path to `guardian.py`, then load the plist with `launchctl`. The template runs daily at 09:00.
- **Linux:** Schedule `python3 "/absolute/path/to/guardian.py" scan --no-open` with cron or a systemd timer.
- **Windows:** Schedule `py "C:\path\to\guardian.py" scan --no-open` with Task Scheduler.

For Claude Code, copy this folder to `~/.claude/skills/personal-guardian/` and copy `agents/personal-guardian.md` to `~/.claude/agents/`. The skill and agent call the same `guardian.py` entry point.
