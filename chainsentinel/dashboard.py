"""Local browser dashboard for streaming ChainSentinel scan progress."""

from __future__ import annotations

import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

from chainsentinel.sarif import write_reports
from chainsentinel.scanner import ScanProgress, SolidityFinding, scan_directory

_HTML = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>ChainSentinel Live Scan</title>
  <style>
    :root { color-scheme: dark; font: 16px system-ui, sans-serif; background: #101820; color: #e8eef2; }
    body { max-width: 900px; margin: 3rem auto; padding: 0 1.25rem; }
    h1 { margin-bottom: .25rem; }
    .muted { color: #9aabb7; overflow-wrap: anywhere; }
    .panel { background: #1b2933; border: 1px solid #334753; border-radius: 12px; padding: 1rem 1.25rem; margin: 1.25rem 0; }
    progress { width: 100%; height: 1rem; accent-color: #52d3a2; }
    #status { font-weight: 650; }
    .finding { border-top: 1px solid #334753; padding: .8rem 0; }
    .finding:first-child { border-top: 0; }
    .severity { font-weight: 700; }
    .CRITICAL, .HIGH { color: #ff8e8e; }
    .MEDIUM { color: #ffd479; }
    .LOW { color: #8ed3ff; }
    code { overflow-wrap: anywhere; }
  </style>
</head>
<body>
  <h1>ChainSentinel</h1>
  <div id="target" class="muted">Connecting to scan...</div>
  <section class="panel">
    <div id="status" role="status" aria-live="polite">Connecting...</div>
    <p id="file" class="muted"></p>
    <progress id="progress" value="0" max="1"></progress>
    <p><span id="counts">0 files scanned · 0 findings</span></p>
  </section>
  <section class="panel">
    <h2>Live findings</h2>
    <p id="changes" class="muted" aria-live="polite">No previous scan to compare.</p>
    <div id="findings" class="muted">No findings reported yet.</div>
  </section>
  <script>
    const status = document.getElementById("status");
    const target = document.getElementById("target");
    const file = document.getElementById("file");
    const progress = document.getElementById("progress");
    const counts = document.getElementById("counts");
    const changes = document.getElementById("changes");
    const findings = document.getElementById("findings");
    let findingCount = 0;
    const stream = new EventSource("/events");

    function clearFindings() {
      findingCount = 0;
      findings.textContent = "No findings reported yet.";
    }

    function addFinding(item) {
      if (findingCount === 0) findings.textContent = "";
      const row = document.createElement("div");
      row.className = "finding";
      const heading = document.createElement("div");
      heading.className = "severity " + item.severity;
      heading.textContent = "[" + item.severity + "] " + item.rule_id + " (" + item.swc_id + ")";
      const detail = document.createElement("div");
      detail.textContent = item.title;
      const location = document.createElement("code");
      location.textContent = item.file + ":" + item.line;
      row.append(heading, detail, location);
      findings.append(row);
      findingCount += 1;
    }

    stream.onmessage = (message) => {
      const event = JSON.parse(message.data);
      if (event.type === "started") {
        clearFindings();
        target.textContent = "Target: " + event.target;
        status.textContent = event.watch_mode
          ? "Scan " + event.scan_number + " running..."
          : "Scanning...";
        changes.textContent = event.watch_mode && event.scan_number > 1
          ? "Re-scanning after source changes..."
          : "No previous scan to compare.";
      } else if (event.type === "progress") {
        progress.max = Math.max(event.total_files, 1);
        progress.value = event.completed_files;
        file.textContent = "Scanned: " + event.file;
        counts.textContent = event.completed_files + " / " + event.total_files +
          " files scanned · " + event.total_findings + " findings";
        event.findings.forEach(addFinding);
      } else if (event.type === "complete") {
        status.textContent = event.watch_mode ? "Watching for Solidity changes..." : "Scan complete";
        counts.textContent = event.files_scanned + " files scanned · " +
          event.total_findings + " findings";
        if (event.watch_mode) {
          if (event.scan_number === 1) {
            changes.textContent = "Baseline saved; waiting for Solidity file changes.";
          } else {
            const details = [
              ...event.added_findings.map((item) =>
                "New: " + item.title + " (" + item.file + ":" + item.line + ")"),
              ...event.resolved_findings.map((item) =>
                "Resolved: " + item.title + " (" + item.file + ":" + item.line + ")")
            ];
            changes.textContent = details.length
              ? details.join(" · ")
              : "No findings added or resolved since previous scan.";
          }
        } else {
          stream.close();
        }
      } else if (event.type === "files_changed") {
        status.textContent = "Source change detected; starting a new scan...";
        changes.textContent = "Changed: " + event.files.join(", ");
      } else if (event.type === "error") {
        status.textContent = "Scan failed: " + event.message;
        if (!event.watch_mode) stream.close();
      } else if (event.type === "stopped") {
        status.textContent = "Watch stopped";
        stream.close();
      }
    };
    stream.onerror = () => {
      if (stream.readyState !== EventSource.CLOSED) status.textContent = "Reconnecting...";
    };
  </script>
</body>
</html>
"""


class _DashboardServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        target: Path,
        sarif_path: Path | None,
        markdown_path: Path | None,
        fail_on_high: bool,
        port: int,
        watch: bool = False,
        watch_interval: float = 0.5,
    ) -> None:
        self.target = target
        self.sarif_path = sarif_path
        self.markdown_path = markdown_path
        self.fail_on_high = fail_on_high
        self.watch = watch
        self.watch_interval = watch_interval
        self.events: list[dict[str, object]] = []
        self.event_condition = threading.Condition()
        self.finished = False
        self.stop_event = threading.Event()
        self.exit_code = 0
        self.scan_thread: threading.Thread | None = None

        class Handler(BaseHTTPRequestHandler):
            def do_GET(handler_self) -> None:
                path = urlsplit(handler_self.path).path
                if path == "/":
                    body = _HTML.encode("utf-8")
                    handler_self.send_response(200)
                    handler_self.send_header("Content-Type", "text/html; charset=utf-8")
                    handler_self.send_header("Content-Length", str(len(body)))
                    handler_self.send_header("Cache-Control", "no-store")
                    handler_self.send_header("X-Content-Type-Options", "nosniff")
                    handler_self.send_header(
                        "Content-Security-Policy",
                        "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; "
                        "connect-src 'self'; base-uri 'none'; frame-ancestors 'none'",
                    )
                    handler_self.end_headers()
                    handler_self.wfile.write(body)
                elif path == "/events":
                    handler_self.send_response(200)
                    handler_self.send_header("Content-Type", "text/event-stream; charset=utf-8")
                    handler_self.send_header("Cache-Control", "no-cache")
                    handler_self.send_header("X-Content-Type-Options", "nosniff")
                    handler_self.end_headers()
                    handler_self.stream_events()
                else:
                    handler_self.send_error(404)

            def stream_events(handler_self) -> None:
                try:
                    cursor = max(0, int(handler_self.headers.get("Last-Event-ID", "-1")) + 1)
                except ValueError:
                    cursor = 0
                with self.event_condition:
                    cursor = min(cursor, len(self.events))
                while True:
                    with self.event_condition:
                        if cursor >= len(self.events) and not self.finished:
                            self.event_condition.wait(timeout=15)
                        event = self.events[cursor] if cursor < len(self.events) else None
                        event_id = cursor
                        if event is not None:
                            cursor += 1
                        finished = self.finished and cursor >= len(self.events)
                    try:
                        if event is None:
                            if finished:
                                return
                            handler_self.wfile.write(b": keep-alive\n\n")
                        else:
                            payload = json.dumps(event, ensure_ascii=True)
                            handler_self.wfile.write(
                                f"id: {event_id}\ndata: {payload}\n\n".encode("utf-8")
                            )
                        handler_self.wfile.flush()
                    except (BrokenPipeError, ConnectionResetError):
                        return
                    if finished:
                        return

            def log_message(handler_self, format_string: str, *args: object) -> None:
                return

        super().__init__(("127.0.0.1", port), Handler)

    def publish(self, event: dict[str, object], terminal: bool = False) -> None:
        with self.event_condition:
            self.events.append(event)
            if terminal:
                self.finished = True
            self.event_condition.notify_all()

    def start_scan(self) -> None:
        self.scan_thread = threading.Thread(target=self._scan, name="chainsentinel-scan", daemon=True)
        self.scan_thread.start()

    def _scan(self) -> None:
        previous_findings: dict[tuple[str, str, int, str], SolidityFinding] = {}
        scan_number = 0
        snapshot = self._source_snapshot()
        while not self.stop_event.is_set():
            scan_number += 1
            self.publish(
                {
                    "type": "started",
                    "target": str(self.target),
                    "watch_mode": self.watch,
                    "scan_number": scan_number,
                }
            )
            files_scanned = 0

            def report_progress(progress: ScanProgress) -> None:
                nonlocal files_scanned
                files_scanned = progress.completed_files
                self.publish(
                    {
                        "type": "progress",
                        "completed_files": progress.completed_files,
                        "total_files": progress.total_files,
                        "file": progress.file,
                        "total_findings": progress.total_findings,
                        "findings": [finding.to_dict() for finding in progress.file_findings],
                    }
                )

            try:
                findings = scan_directory(self.target, on_progress=report_progress)
                write_reports(findings, sarif_path=self.sarif_path, markdown_path=self.markdown_path)
                current_findings = {
                    (f.rule_id, f.file, f.line, f.title): f for f in findings
                }
                added = current_findings.keys() - previous_findings.keys()
                resolved = previous_findings.keys() - current_findings.keys()
                self.exit_code = int(
                    self.fail_on_high and any(f.severity in {"CRITICAL", "HIGH"} for f in findings)
                )
                self.publish(
                    {
                        "type": "complete",
                        "scan_number": scan_number,
                        "files_scanned": files_scanned,
                        "total_findings": len(findings),
                        "watch_mode": self.watch,
                        "added_findings": [
                            current_findings[key].to_dict()
                            for key in sorted(added) if scan_number > 1
                        ],
                        "resolved_findings": [
                            previous_findings[key].to_dict() for key in sorted(resolved)
                        ],
                    },
                    terminal=not self.watch,
                )
                previous_findings = current_findings
            except Exception as exc:
                self.exit_code = 2
                print(f"[ChainSentinel] Dashboard scan failed: {exc}", file=sys.stderr)
                self.publish(
                    {"type": "error", "message": str(exc), "watch_mode": self.watch},
                    terminal=not self.watch,
                )
                if not self.watch:
                    return

            if not self.watch:
                return

            while not self.stop_event.wait(self.watch_interval):
                current_snapshot = self._source_snapshot()
                changed_files = sorted(
                    path
                    for path in snapshot.keys() | current_snapshot.keys()
                    if snapshot.get(path) != current_snapshot.get(path)
                )
                if not changed_files:
                    continue
                self.stop_event.wait(min(0.25, self.watch_interval))
                current_snapshot = self._source_snapshot()
                changed_files = sorted(
                    path
                    for path in snapshot.keys() | current_snapshot.keys()
                    if snapshot.get(path) != current_snapshot.get(path)
                )
                if not changed_files:
                    snapshot = current_snapshot
                    continue
                snapshot = current_snapshot
                self.publish({"type": "files_changed", "files": changed_files})
                break

    def _source_snapshot(self) -> dict[str, tuple[int, int]]:
        if self.target.is_file():
            files = [self.target] if self.target.suffix == ".sol" else []
        else:
            files = sorted(self.target.rglob("*.sol"))
        snapshot: dict[str, tuple[int, int]] = {}
        for path in files:
            if "attacker" in path.parts:
                continue
            try:
                metadata = path.stat()
            except FileNotFoundError:
                continue
            label = path.name if self.target.is_file() else path.relative_to(self.target).as_posix()
            snapshot[label] = (metadata.st_mtime_ns, metadata.st_size)
        return snapshot


def serve_dashboard(
    target: Path,
    sarif_path: Path | None = None,
    markdown_path: Path | None = None,
    fail_on_high: bool = False,
    port: int = 8765,
    watch: bool = False,
) -> int:
    """Run a loopback-only dashboard with optional continuous change monitoring."""
    server = _DashboardServer(target, sarif_path, markdown_path, fail_on_high, port, watch)
    server.start_scan()
    print(f"[ChainSentinel] Live dashboard: http://127.0.0.1:{server.server_port}")
    print("[ChainSentinel] Press Ctrl+C to stop the dashboard.")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.stop_event.set()
        server.publish({"type": "stopped"}, terminal=True)
        server.server_close()
    if server.scan_thread is not None:
        server.scan_thread.join()
    return server.exit_code
