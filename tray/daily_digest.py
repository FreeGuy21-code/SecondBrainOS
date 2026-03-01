import os
import re
import json
import threading
import time
import asyncio
import httpx
import ctypes
from datetime import datetime, timedelta
from pathlib import Path

OLLAMA_URL = "http://localhost:11434/api/generate"
MODEL      = "llama3.2"

MB_OK              = 0x00000000
MB_ICONINFORMATION = 0x00000040
MB_ICONWARNING     = 0x00000030
MB_TOPMOST         = 0x00040000


class DailyDigest:
    """
    Runs in the background and fires a morning summary popup at a set hour.
    Also lets you trigger it manually from the tray menu.
    Logs every event to ~/.secondbrain/digest_log.json for daily rollup.
    """

    DIGEST_HOUR = 9  # 9 AM

    def __init__(self, get_stats_fn, get_threats_fn,
                 get_privacy_fn, ollama_available=True):
        self.get_stats   = get_stats_fn
        self.get_threats = get_threats_fn   # returns threat_log list
        self.get_privacy = get_privacy_fn   # returns top privacy risks
        self.ollama_available = ollama_available
        self.running     = False

        self.log_dir  = Path(os.path.expanduser("~")) / ".secondbrain"
        self.log_dir.mkdir(parents=True, exist_ok=True)
        self.log_path = self.log_dir / "digest_log.json"

        self._load_log()
        print("[DIGEST]: Daily digest initialized")

    # ── Event logging ──────────────────────────────────────
    def _load_log(self):
        try:
            if self.log_path.exists():
                with open(self.log_path, "r") as f:
                    self.log = json.load(f)
            else:
                self.log = []
        except Exception:
            self.log = []

    def _save_log(self):
        try:
            # Keep only last 30 days
            cutoff   = (datetime.now() - timedelta(days=30)).isoformat()
            self.log = [e for e in self.log if e.get("timestamp","") >= cutoff]
            with open(self.log_path, "w") as f:
                json.dump(self.log, f, indent=2)
        except Exception as e:
            print(f"[DIGEST LOG ERROR]: {e}")

    def log_event(self, event_type: str, detail: str):
        """Call this from tray_app whenever something notable happens."""
        self.log.append({
            "timestamp":  datetime.now().isoformat(),
            "event_type": event_type,
            "detail":     detail,
        })
        self._save_log()

    # ── Background scheduler ───────────────────────────────
    def start(self, loop: asyncio.AbstractEventLoop):
        self.running = True
        self._loop   = loop

        def _scheduler():
            last_digest_date = None
            while self.running:
                now = datetime.now()
                if (now.hour == self.DIGEST_HOUR
                        and now.date() != last_digest_date):
                    last_digest_date = now.date()
                    asyncio.run_coroutine_threadsafe(
                        self._build_and_show(), loop
                    )
                time.sleep(60)  # check every minute

        threading.Thread(target=_scheduler, daemon=True).start()
        print(f"[DIGEST]: Scheduler running — digest at {self.DIGEST_HOUR}:00 daily")

    def stop(self):
        self.running = False

    # ── Manual trigger from tray ───────────────────────────
    def show_now(self, loop: asyncio.AbstractEventLoop):
        asyncio.run_coroutine_threadsafe(self._build_and_show(), loop)

    # ── Build digest ───────────────────────────────────────
    async def _build_and_show(self):
        try:
            stats   = self.get_stats()
            threats = self.get_threats()
            privacy = self.get_privacy(5)

            # Today's events from log
            today      = datetime.now().date().isoformat()
            today_events = [e for e in self.log
                            if e.get("timestamp","").startswith(today)]

            files_scanned    = stats.get("total_scanned",    0)
            threats_detected = stats.get("threats_detected", 0)
            alerts_fired     = stats.get("alerts_fired",     0)
            apps_monitored   = stats.get("apps_monitored",   0)

            # Build summary text
            if self.ollama_available and (threats or privacy or today_events):
                summary = await self._ai_summary(
                    stats, threats, privacy, today_events
                )
            else:
                summary = self._rule_based_summary(
                    stats, threats, privacy, today_events
                )

            self._show_popup(summary, stats, threats, privacy)

        except Exception as e:
            print(f"[DIGEST ERROR]: {e}")

    async def _ai_summary(self, stats, threats, privacy, events) -> str:
        system = """You are SecondBrain OS giving a user their daily security digest.
        Be friendly, clear, and brief. Like a smart assistant, not a robot.
        No bullet points in the summary — write naturally."""

        threat_names = [os.path.basename(t.get("file_path","?")) for t in threats[:5]]
        risky_apps   = [f"{p['name']} (risk {p['risk_score']}/100)" for p in privacy[:3]]
        event_types  = list(set(e["event_type"] for e in events[:10]))

        prompt = f"""
        Write a friendly daily security digest for the user. Today's data:

        Files scanned: {stats.get('total_scanned', 0)}
        Threats found: {stats.get('threats_detected', 0)}
        Privacy alerts: {stats.get('alerts_fired', 0)}
        Apps monitored: {stats.get('apps_monitored', 0)}
        Threat files: {threat_names or 'none'}
        Risky apps: {risky_apps or 'none'}
        Events today: {event_types or 'quiet day'}

        Write 3-4 sentences MAX. Be conversational.
        Start with how the day looked overall (safe/busy/concerning).
        Mention the most important thing that happened if anything did.
        End with a reassuring or cautionary note depending on the day.
        """

        try:
            async with httpx.AsyncClient(timeout=20.0) as client:
                res = await client.post(OLLAMA_URL, json={
                    "model":   MODEL,
                    "prompt":  prompt,
                    "system":  system,
                    "stream":  False,
                    "options": {"temperature": 0.5}
                })
                return res.json().get("response", "").strip()
        except Exception as e:
            print(f"[DIGEST AI ERROR]: {e}")
            return self._rule_based_summary(stats, {}, [], [])

    def _rule_based_summary(self, stats, threats, privacy, events) -> str:
        scanned  = stats.get("total_scanned",    0)
        detected = stats.get("threats_detected", 0)
        alerts   = stats.get("alerts_fired",     0)

        if detected == 0 and alerts == 0:
            return (
                f"All clear! SecondBrain scanned {scanned} files today and "
                f"found nothing suspicious. Your system is running clean."
            )
        elif detected > 0:
            return (
                f"SecondBrain had a busy day — {detected} threat{'s' if detected>1 else ''} "
                f"detected across {scanned} scanned files. "
                f"{alerts} privacy alert{'s' if alerts>1 else ''} were also fired. "
                f"Check your quarantine folder for blocked files."
            )
        else:
            return (
                f"SecondBrain scanned {scanned} files today with no direct threats, "
                f"but fired {alerts} privacy alert{'s' if alerts>1 else ''} on running apps. "
                f"Review the privacy report for details."
            )

    # ── Popup ──────────────────────────────────────────────
    def _show_popup(self, summary: str, stats: dict,
                    threats: list, privacy: list):
        def _show():
            date_str = datetime.now().strftime("%A, %B %d %Y")
            scanned  = stats.get("total_scanned",    0)
            detected = stats.get("threats_detected", 0)
            alerts   = stats.get("alerts_fired",     0)
            apps     = stats.get("apps_monitored",   0)

            # Stats grid
            stats_block = (
                f"  🔍 Files scanned:    {scanned}\n"
                f"  🚨 Threats blocked:  {detected}\n"
                f"  🔔 Privacy alerts:   {alerts}\n"
                f"  👁 Apps monitored:   {apps}\n"
            )

            # Top threats
            threat_block = ""
            if threats:
                threat_block = "\nTop threats caught:\n"
                for t in threats[:3]:
                    name  = os.path.basename(t.get("file_path", "unknown"))
                    level = t.get("threat_level", "?")
                    threat_block += f"  ⛔ {name} [{level}]\n"

            # Top risky apps
            app_block = ""
            if privacy:
                app_block = "\nRiskiest apps today:\n"
                for p in privacy[:3]:
                    app_block += f"  ⚠️  {p['name']}  —  risk {p['risk_score']}/100\n"

            msg = (
                f"YOUR DAILY SECURITY DIGEST\n"
                f"{date_str}\n"
                f"━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n\n"
                f"{summary}\n\n"
                f"━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n"
                f"TODAY'S STATS\n\n"
                f"{stats_block}"
                f"{threat_block}"
                f"{app_block}\n"
                f"━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n"
                f"SecondBrain OS — running 100% locally"
            )

            icon = MB_ICONWARNING if stats.get("threats_detected", 0) > 0 \
                   else MB_ICONINFORMATION

            ctypes.windll.user32.MessageBoxW(
                0, msg,
                f"🧠 SecondBrain Daily Digest — {datetime.now().strftime('%b %d')}",
                MB_OK | icon | MB_TOPMOST
            )

        threading.Thread(target=_show, daemon=True).start()