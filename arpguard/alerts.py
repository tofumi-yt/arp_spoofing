"""Alert output: console, JSON-lines log file and an HTML report."""
from __future__ import annotations

import html
import json
import os
import sys
from datetime import datetime, timezone

from .detector import Alert

COLORS = {"LOW": "\033[36m", "MEDIUM": "\033[33m", "HIGH": "\033[91m", "CRITICAL": "\033[95;1m"}
RESET = "\033[0m"


def iso(ts: float) -> str:
    return datetime.fromtimestamp(ts, tz=timezone.utc).isoformat(timespec="milliseconds")


class AlertSink:
    def __init__(self, log_path: str | None = None, quiet: bool = False):
        self.alerts: list[Alert] = []
        self.quiet = quiet
        self._color = sys.stdout.isatty()
        self._log = None
        if log_path:
            self._log = open(log_path, "a", encoding="utf-8")
            try:
                os.chmod(log_path, 0o600)
            except OSError:
                pass

    def send(self, alert: Alert) -> None:
        self.alerts.append(alert)
        record = alert.to_dict()
        record["time"] = iso(alert.ts)
        if self._log:
            self._log.write(json.dumps(record) + "\n")
            self._log.flush()
        if not self.quiet:
            line = f"[{record['time']}] {alert.severity:8} {alert.rule}: {alert.message}"
            if self._color:
                line = COLORS.get(alert.severity, "") + line + RESET
            print(line, flush=True)

    def close(self) -> None:
        if self._log:
            self._log.close()
            self._log = None


def write_html_report(path: str, alerts: list[Alert], stats: dict) -> None:
    rows = []
    for a in alerts:
        rows.append(
            "<tr class='{sev}'><td>{t}</td><td>{sev}</td><td>{rule}</td><td>{ip}</td>"
            "<td>{old}</td><td>{new}</td><td>{msg}</td></tr>".format(
                sev=html.escape(a.severity), t=html.escape(iso(a.ts)), rule=html.escape(a.rule),
                ip=html.escape(a.ip), old=html.escape(a.old_mac or "-"),
                new=html.escape(a.new_mac), msg=html.escape(a.message)))
    stat_rows = "".join(f"<tr><td>{html.escape(str(k))}</td><td>{html.escape(str(v))}</td></tr>"
                        for k, v in stats.items())
    doc = f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<title>ARPGuard report</title>
<style>
body{{font-family:Arial,sans-serif;margin:24px;color:#222}}
table{{border-collapse:collapse;margin-bottom:24px}}
td,th{{border:1px solid #bbb;padding:6px 10px;font-size:14px;text-align:left}}
th{{background:#eee}}
tr.CRITICAL td{{background:#f5c6e8}} tr.HIGH td{{background:#f8d0d0}}
tr.MEDIUM td{{background:#fdecc8}} tr.LOW td{{background:#d8eef5}}
</style></head><body>
<h1>ARPGuard report</h1>
<p>Generated: {html.escape(iso(datetime.now(timezone.utc).timestamp()))}</p>
<h2>Summary</h2><table>{stat_rows}</table>
<h2>Alerts ({len(alerts)})</h2>
<table><tr><th>Time (UTC)</th><th>Severity</th><th>Rule</th><th>IP</th><th>Expected MAC</th>
<th>Seen MAC</th><th>Message</th></tr>{''.join(rows) or '<tr><td colspan=7>No alerts</td></tr>'}</table>
</body></html>"""
    with open(path, "w", encoding="utf-8") as f:
        f.write(doc)
