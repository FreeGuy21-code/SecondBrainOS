import sys
import os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import pystray
from PIL import Image, ImageDraw
import threading
import asyncio
import time
from datetime import datetime

from security_engine import SecurityEngine
from sandbox import Sandbox
from notifier import ThreatNotifier
from watcher import SystemWatcher
from startup import register_startup, is_registered
from privacy_agent import PrivacyAgent
from hud import SecondBrainHUD
from content_scanner import ContentScanner
from download_watcher import DownloadWatcher
from file_summarizer import FileSummarizer
from daily_digest import DailyDigest


class SecondBrainTray:

    def __init__(self, ollama_available=True, docker_available=True):
        self.ollama_available = ollama_available
        self.docker_available = docker_available
        self.active_threats   = {}
        self.active_alerts    = {}
        self.loop             = asyncio.new_event_loop()
        self.icon             = None

        self.security   = SecurityEngine(ollama_available=ollama_available)
        self.sandbox    = Sandbox()
        self.scanner    = ContentScanner()
        self.notifier   = ThreatNotifier(
            on_block   = self.handle_block,
            on_sandbox = self.handle_sandbox,
            on_allow   = self.handle_allow,
        )
        self.watcher    = SystemWatcher(on_file_change=self.on_file_change)
        self.dl_watcher = DownloadWatcher(on_new_file=self.on_new_download)
        self.privacy    = PrivacyAgent(
            ollama_available = ollama_available,
            on_alert         = self.on_privacy_alert,
        )
        self.hud = SecondBrainHUD(
            get_stats_fn     = self._combined_stats,
            get_top_risks_fn = self.privacy.get_top_risks,
        )
        self.summarizer = FileSummarizer(ollama_available=ollama_available)
        self.digest     = DailyDigest(
            get_stats_fn   = self._combined_stats,
            get_threats_fn = self.security.get_threat_log,
            get_privacy_fn = self.privacy.get_top_risks,
            ollama_available = ollama_available,
        )

        if not is_registered():
            register_startup()
            print("[STARTUP]: Registered to run on Windows boot")

    def _combined_stats(self) -> dict:
        sec     = self.security.get_stats()
        privacy = self.privacy.get_stats()
        return {
            "apps_monitored":   privacy.get("apps_monitored",  0),
            "threats_detected": sec.get("threats_detected",    0),
            "total_scanned":    sec.get("total_scanned",       0),
            "alerts_fired":     privacy.get("alerts_fired",    0),
        }

    def create_icon_image(self, color="#ED1C24") -> Image.Image:
        size  = 64
        image = Image.new("RGBA", (size, size), (0, 0, 0, 0))
        draw  = ImageDraw.Draw(image)
        draw.ellipse([2,  2,  size-2,  size-2],  fill=color)
        draw.ellipse([18, 18, size-18, size-18], fill="white")
        draw.ellipse([24, 24, size-24, size-24], fill=color)
        return image

    # ── File Watcher ───────────────────────────────────────
    def on_file_change(self, file_path: str, event_type: str):
        asyncio.run_coroutine_threadsafe(
            self._scan_file(file_path, event_type),
            self.loop
        )

    async def _scan_file(self, file_path: str, event_type: str):
        print(f"[SCAN]: {event_type} — {file_path}")
        result = await self.security.scan_file(file_path)
        level  = result.get("threat_level", "NONE")

        if result.get("skipped") or result.get("cached"):
            return

        if level in ["HIGH", "CRITICAL"]:
            if self.icon:
                self.icon.icon = self.create_icon_image("#FF0000")

            threat = {
                "file_path":    file_path,
                "threat_level": level,
                "explanation":  result.get("explanation", "Threat detected"),
                "threat_types": result.get("threat_types", []),
                "result":       result,
                "timestamp":    datetime.now().strftime("%H:%M:%S"),
            }
            self.active_threats[file_path] = threat
            self.digest.log_event("threat_detected",
                                  f"{os.path.basename(file_path)} [{level}]")
            self.notifier.notify(
                f"🚨 {level} THREAT DETECTED",
                f"{os.path.basename(file_path)} — Click tray icon for details"
            )
            self.notifier.show_threat_popup(threat)

        elif level == "MEDIUM":
            self.notifier.notify(
                "⚠️ Suspicious File",
                f"{os.path.basename(file_path)} — Medium risk detected"
            )

    # ── Download Interceptor ───────────────────────────────
    def on_new_download(self, file_path: str):
        print(f"[INTERCEPT]: {file_path}")

        def _scan_and_show():
            scan_result = self.scanner.extract_content(file_path)
            print(f"[CONTENT SCAN]: {len(scan_result.get('warnings', []))} warnings")

            # Get AI summary if file type supports it
            summary = None
            if self.summarizer.can_summarise(file_path):
                future = asyncio.run_coroutine_threadsafe(
                    self.summarizer.summarise(file_path, scan_result),
                    self.loop
                )
                try:
                    summary = future.result(timeout=25)
                except Exception as e:
                    print(f"[SUMMARIZER]: timed out — {e}")

            # Inject summary into scan_result so notifier can show it
            if summary:
                scan_result["ai_summary"] = summary

            self.notifier.show_download_intercept(
                file_path   = file_path,
                scan_result = scan_result,
                on_sandbox  = self._sandbox_file,
                on_open     = self._open_file,
                on_delete   = self._delete_file,
            )

            # Log the event for daily digest
            self.digest.log_event("download_intercepted",
                                  os.path.basename(file_path))

        threading.Thread(target=_scan_and_show, daemon=True).start()

    def _sandbox_file(self, file_path: str):
        if not self.sandbox.is_available():
            self.notifier.notify(
                "❌ Sandbox Unavailable",
                "Start Docker Desktop first"
            )
            return

        self.notifier.notify(
            "🐳 Sandbox Starting",
            f"Analysing {os.path.basename(file_path)} safely..."
        )

        def _run():
            result = self.sandbox.run_file(file_path)
            output = result.get("output") or result.get("error") or "No output"
            # Get AI verdict on the sandbox output
            future  = asyncio.run_coroutine_threadsafe(
                self.security.ai_interpret_sandbox(file_path, output),
                self.loop
            )
            try:
                verdict = future.result(timeout=30)
            except Exception:
                verdict = None
            self.notifier.show_sandbox_output(output, file_path, verdict)

        threading.Thread(target=_run, daemon=True).start()

    def _open_file(self, file_path: str):
        print(f"[OPEN]: {file_path}")
        os.startfile(file_path)

    def _delete_file(self, file_path: str):
        try:
            os.remove(file_path)
            self.notifier.notify(
                "🗑️ File Deleted",
                f"{os.path.basename(file_path)} deleted"
            )
            print(f"[DELETE]: {file_path}")
        except Exception as e:
            self.notifier.notify("❌ Delete Failed", str(e))

    # ── Privacy Agent ──────────────────────────────────────
    def on_privacy_alert(self, alert: dict):
        app_name   = alert.get("app_name",   "Unknown")
        risk_score = alert.get("risk_score", 0)
        hits       = alert.get("sensitive_hits", [])
        profile    = alert.get("profile")

        self.active_alerts[app_name] = alert
        self.digest.log_event("privacy_alert",
                              f"{app_name} risk={risk_score}")

        if self.icon:
            self.icon.icon = self.create_icon_image("#FF8C00")

        parts = []
        if [h for h in hits if "file" in h.get("type", "")]:
            parts.append("reading sensitive files")
        if alert.get("network_calls"):
            parts.append("making network connections")
        if [h for h in hits if "process" in h.get("type", "")]:
            parts.append("spawning suspicious processes")
        if profile and profile.permission_hits:
            perms = ", ".join(
                set(p.get("permission", "") for p in profile.permission_hits)
            )
            parts.append(f"accessing {perms}")

        summary = (
            f"{app_name} is " + ", ".join(parts)
            if parts else f"{app_name} shows suspicious behavior"
        )

        self.notifier.notify(
            f"🔍 Privacy Alert — {app_name}",
            f"Risk score: {risk_score}/100. {summary}"
        )

        if profile and profile.ai_verdict:
            self.notifier.show_privacy_popup(app_name, risk_score, profile)

        asyncio.run_coroutine_threadsafe(
            self._show_resolution(alert),
            self.loop
        )

        print(f"[PRIVACY ALERT]: {app_name} risk={risk_score}")

    async def _show_resolution(self, alert: dict):
        profile  = alert.get("profile")
        app_name = alert.get("app_name", "Unknown")
        if not profile:
            return
        resolution = await self.privacy.ai_resolve(profile, alert)
        self.notifier.show_resolution_popup(
            app_name    = app_name,
            issue       = resolution.get("issue",       "Suspicious behavior detected"),
            why_unusual = resolution.get("why_unusual", "This is not normal app behavior"),
            how_to_fix  = resolution.get("how_to_fix",  ["Restart the app", "Check for updates"])
        )

    # ── Threat Handlers ────────────────────────────────────
    def handle_block(self, threat: dict):
        file_path = threat.get("file_path")
        result    = self.security.quarantine_file(file_path)
        if result["success"]:
            self.notifier.notify(
                "✅ File Quarantined",
                f"{os.path.basename(file_path)} blocked and quarantined"
            )
        else:
            self.notifier.notify("❌ Quarantine Failed", result.get("error", ""))
        self.active_threats.pop(file_path, None)
        self._reset_icon()

    def handle_sandbox(self, threat: dict):
        file_path = threat.get("file_path")
        if not self.sandbox.is_available():
            self.notifier.notify(
                "❌ Sandbox Unavailable",
                "Start Docker Desktop first"
            )
            return
        self.notifier.notify(
            "🐳 Sandbox Starting",
            f"Running {os.path.basename(file_path)} in isolated Linux container..."
        )
        def _run():
            result  = self.sandbox.run_file(file_path)
            output  = result.get("output") or result.get("error") or "No output"
            future  = asyncio.run_coroutine_threadsafe(
                self.security.ai_interpret_sandbox(file_path, output),
                self.loop
            )
            try:
                verdict = future.result(timeout=30)
            except Exception:
                verdict = None
            self.notifier.show_sandbox_output(output, file_path, verdict)
        threading.Thread(target=_run, daemon=True).start()
        self.active_threats.pop(file_path, None)
        self._reset_icon()

    def handle_allow(self, threat: dict):
        file_path = threat.get("file_path")
        self.security.whitelist_file(file_path)
        self.active_threats.pop(file_path, None)
        self._reset_icon()
        self.notifier.notify(
            "✅ File Allowed",
            f"{os.path.basename(file_path)} whitelisted"
        )

    def _reset_icon(self):
        if self.icon and not self.active_threats and not self.active_alerts:
            self.icon.icon = self.create_icon_image("#ED1C24")

    # ── Tray Menu ──────────────────────────────────────────
    def show_threats(self, icon=None, item=None):
        if not self.active_threats:
            self.notifier.notify("✅ No File Threats", "No malicious files detected")
            return
        for path, threat in list(self.active_threats.items()):
            self.notifier.show_threat_popup(threat)

    def show_privacy_report(self, icon=None, item=None):
        top = self.privacy.get_top_risks(5)
        if not top:
            self.notifier.notify("✅ All Apps Clean", "No suspicious app behavior")
            return
        for app in top[:2]:
            pid = app.get("pid")
            if pid and pid in self.privacy.app_profiles:
                profile = self.privacy.app_profiles[pid]
                self.notifier.show_privacy_popup(
                    app["name"], app["risk_score"], profile
                )

    def open_quarantine(self, icon=None, item=None):
        path = str(self.security.quarantine_dir)
        os.makedirs(path, exist_ok=True)
        os.startfile(path)

    def show_stats(self, icon=None, item=None):
        s = self._combined_stats()
        self.notifier.notify(
            "📊 SecondBrain Stats",
            f"Apps: {s['apps_monitored']} | "
            f"Alerts: {s['alerts_fired']} | "
            f"Scanned: {s['total_scanned']} | "
            f"Threats: {s['threats_detected']}"
        )

    def show_digest(self, icon=None, item=None):
        self.digest.show_now(self.loop)

    def exit_app(self, icon=None, item=None):
        print("[EXIT]: Stopping SecondBrain OS...")
        self.privacy.stop()
        self.hud.stop()
        self.watcher.stop()
        self.dl_watcher.stop()
        self.digest.stop()
        if self.icon:
            self.icon.stop()

    def build_menu(self):
        s            = self._combined_stats()
        threat_count = len(self.active_threats)
        alert_count  = len(self.active_alerts)

        return pystray.Menu(
            pystray.MenuItem("🧠 SecondBrain OS — Active",  None, enabled=False),
            pystray.MenuItem(
                f"👁 Monitoring {s['apps_monitored']} apps",
                None, enabled=False
            ),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem(
                f"🔴 File Threats ({threat_count})" if threat_count
                else "✅ No File Threats",
                self.show_threats
            ),
            pystray.MenuItem(
                f"🔍 Privacy Alerts ({alert_count})" if alert_count
                else "✅ Apps Behaving Normally",
                self.show_privacy_report
            ),
            pystray.MenuItem("📊 View Stats",        self.show_stats),
            pystray.MenuItem("📋 Daily Digest",       self.show_digest),
            pystray.MenuItem("📁 Open Quarantine",    self.open_quarantine),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem(
                f"🤖 AI: {'ON' if self.ollama_available else 'OFF'}  |  "
                f"🐳 Sandbox: {'ON' if self.sandbox.is_available() else 'OFF'}",
                None, enabled=False
            ),
            pystray.Menu.SEPARATOR,
            pystray.MenuItem("❌ Exit SecondBrain", self.exit_app),
        )

    def run(self):
        def run_loop():
            asyncio.set_event_loop(self.loop)
            self.loop.run_forever()

        threading.Thread(target=run_loop, daemon=True).start()
        self.watcher.start()
        self.dl_watcher.start()
        self.privacy.start(self.loop)
        self.hud.start()
        self.digest.start(self.loop)

        self.notifier.notify(
            "🧠 SecondBrain OS Active",
            "Intercepting all downloads. Monitoring all apps."
        )

        image     = self.create_icon_image()
        self.icon = pystray.Icon(
            name  = "SecondBrainOS",
            icon  = image,
            title = "SecondBrain OS — Privacy Guardian",
            menu  = self.build_menu()
        )

        print("[TRAY]: SecondBrain OS running")
        print("[TRAY]: Right-click tray icon for options")
        self.icon.run()