import os
import sys
import json
import time
import psutil
import threading
import asyncio
import httpx
import re
from datetime import datetime
from pathlib import Path
from collections import defaultdict

OLLAMA_URL = "http://localhost:11434/api/generate"
MODEL      = "llama3.2"

TRUSTED_APPS = {
    "system", "registry", "smss.exe", "csrss.exe",
    "wininit.exe", "services.exe", "lsass.exe",
    "svchost.exe", "dwm.exe", "explorer.exe",
    "taskhostw.exe", "sihost.exe", "fontdrvhost.exe",
}

SENSITIVE_PATHS = [
    os.path.expanduser("~\\Documents"),
    os.path.expanduser("~\\Desktop"),
    os.path.expanduser("~\\Downloads"),
    os.path.expanduser("~\\Pictures"),
    os.path.expanduser("~\\Videos"),
    os.path.expanduser("~\\AppData\\Roaming\\Mozilla"),
    os.path.expanduser("~\\AppData\\Local\\Google\\Chrome"),
    os.path.expanduser("~\\AppData\\Roaming\\Microsoft\\Credentials"),
    os.path.expanduser("~\\.ssh"),
    os.path.expanduser("~\\.aws"),
]

SUSPICIOUS_EXTENSIONS = {
    ".key", ".pem", ".env", ".credentials",
    ".wallet", ".keystore", ".pfx", ".p12"
}

class AppProfile:

    def __init__(self, pid: int, name: str, exe: str):
        self.pid             = pid
        self.name            = name
        self.exe             = exe
        self.files_read      = set()
        self.files_written   = set()
        self.network_calls   = []
        self.child_processes = []
        self.sensitive_hits  = []
        self.permission_hits = []
        self.started_at      = datetime.now().isoformat()
        self.last_seen       = datetime.now().isoformat()
        self.risk_score      = 0
        self.ai_verdict      = None
        self.ai_verdict_time = None

    def to_dict(self) -> dict:
        return {
            "pid":             self.pid,
            "name":            self.name,
            "exe":             self.exe,
            "files_read":      list(self.files_read)[:20],
            "files_written":   list(self.files_written)[:20],
            "network_calls":   self.network_calls[:20],
            "child_processes": self.child_processes[:10],
            "sensitive_hits":  self.sensitive_hits[:10],
            "permission_hits": self.permission_hits[:10],
            "risk_score":      self.risk_score,
            "ai_verdict":      self.ai_verdict,
            "started_at":      self.started_at,
            "last_seen":       self.last_seen,
        }


class PrivacyAgent:

    def __init__(self, ollama_available=True, on_alert=None):
        self.ollama_available = ollama_available
        self.on_alert         = on_alert
        self.app_profiles     = {}
        self.running          = False
        self.loop             = None
        self.known_pids       = set()
        self.alert_cooldown   = {}
        self.stats = {
            "apps_monitored": 0,
            "sensitive_hits": 0,
            "network_calls":  0,
            "alerts_fired":   0,
        }

        self.log_dir = Path(os.path.expanduser("~")) / ".secondbrain" / "privacy_logs"
        self.log_dir.mkdir(parents=True, exist_ok=True)
        print("[PRIVACY]: Agent initialized")

    # ── Layer 1: File System Monitor ──────────────────────
    def check_file_access(self, proc: psutil.Process, profile: AppProfile):
        try:
            open_files = proc.open_files()
            for f in open_files:
                path = f.path.lower()

                for sensitive in SENSITIVE_PATHS:
                    if path.startswith(sensitive.lower()):
                        if path not in profile.files_read:
                            profile.files_read.add(path)
                            hit = {
                                "type":      "sensitive_file_access",
                                "path":      f.path,
                                "timestamp": datetime.now().isoformat(),
                            }
                            profile.sensitive_hits.append(hit)
                            profile.risk_score += 10
                            self.stats["sensitive_hits"] += 1
                            print(f"[FILE]: {profile.name} reading {f.path}")

                ext = Path(path).suffix.lower()
                if ext in SUSPICIOUS_EXTENSIONS:
                    hit = {
                        "type":      "suspicious_file_type",
                        "path":      f.path,
                        "extension": ext,
                        "timestamp": datetime.now().isoformat(),
                    }
                    profile.sensitive_hits.append(hit)
                    profile.risk_score += 25
                    print(f"[FILE ALERT]: {profile.name} accessing {ext}: {f.path}")

        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass

    # ── Layer 2: Network Monitor ───────────────────────────
    def check_network_activity(self, proc: psutil.Process, profile: AppProfile):
        try:
            connections = proc.net_connections()
            for conn in connections:
                if conn.status == "ESTABLISHED" and conn.raddr:
                    ip   = conn.raddr.ip
                    port = conn.raddr.port

                    existing = [c for c in profile.network_calls
                                if c["ip"] == ip and c["port"] == port]
                    if not existing:
                        call = {
                            "ip":        ip,
                            "port":      port,
                            "timestamp": datetime.now().isoformat(),
                        }
                        profile.network_calls.append(call)
                        self.stats["network_calls"] += 1
                        print(f"[NET]: {profile.name} → {ip}:{port}")

                        suspicious_ports = {4444, 1337, 31337, 8080, 9999}
                        if port in suspicious_ports:
                            profile.risk_score += 30
                            hit = {
                                "type":      "suspicious_port",
                                "ip":        ip,
                                "port":      port,
                                "timestamp": datetime.now().isoformat(),
                            }
                            profile.sensitive_hits.append(hit)

        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass

    # ── Layer 3: Process Monitor ───────────────────────────
    def check_child_processes(self, proc: psutil.Process, profile: AppProfile):
        try:
            children = proc.children(recursive=True)
            for child in children:
                try:
                    child_name = child.name().lower()
                    if child_name not in [c.get("name","").lower() for c in profile.child_processes]:
                        entry = {
                            "pid":       child.pid,
                            "name":      child.name(),
                            "cmdline":   " ".join(child.cmdline()[:5]),
                            "timestamp": datetime.now().isoformat(),
                        }
                        profile.child_processes.append(entry)

                        dangerous = {
                            "powershell.exe", "cmd.exe", "wscript.exe",
                            "cscript.exe", "mshta.exe", "regsvr32.exe"
                        }
                        if child_name in dangerous:
                            profile.risk_score += 40
                            hit = {
                                "type":      "dangerous_child_process",
                                "name":      child.name(),
                                "cmdline":   entry["cmdline"],
                                "timestamp": datetime.now().isoformat(),
                            }
                            profile.sensitive_hits.append(hit)
                            print(f"[PROCESS ALERT]: {profile.name} spawned {child.name()}")

                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    pass

        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass

    # ── Layer 4: Permission Monitor ────────────────────────
    def check_permissions(self, proc: psutil.Process, profile: AppProfile):
        try:
            try:
                maps = proc.memory_maps()
                permission_dlls = {
                    "avrt.dll":     "audio/microphone",
                    "mfplat.dll":   "media/camera",
                    "winmm.dll":    "audio",
                    "dsound.dll":   "audio",
                    "audioses.dll": "microphone",
                }
                for m in maps:
                    dll_name = Path(m.path).name.lower() if m.path else ""
                    if dll_name in permission_dlls:
                        perm = permission_dlls[dll_name]
                        if perm not in [p.get("permission") for p in profile.permission_hits]:
                            hit = {
                                "permission": perm,
                                "dll":        dll_name,
                                "timestamp":  datetime.now().isoformat(),
                            }
                            profile.permission_hits.append(hit)
                            profile.risk_score += 5
                            print(f"[PERMISSION]: {profile.name} using {perm}")
            except (psutil.AccessDenied, NotImplementedError):
                pass

        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass

    # ── Layer 5: AI Explainer ──────────────────────────────
    async def ai_explain(self, profile: AppProfile) -> str:
        if not self.ollama_available:
            return self._rule_based_verdict(profile)

        system = """You are a privacy expert explaining app behavior to a non-technical user.
        Use simple, clear language. No jargon. Max 3 sentences.
        Be direct about risks. Don't be alarmist about normal behavior."""

        prompt = f"""
        App: {profile.name}
        Path: {profile.exe}
        Risk score: {profile.risk_score}/100

        What it's doing:
        - Sensitive file hits: {len(profile.sensitive_hits)}
        - Network connections: {len(profile.network_calls)}
        - Child processes: {len(profile.child_processes)}
        - Permission hits: {len(profile.permission_hits)}

        Sensitive hits: {json.dumps(profile.sensitive_hits[:5])}
        Network calls:  {json.dumps(profile.network_calls[:5])}
        Child processes:{json.dumps(profile.child_processes[:3])}

        Explain in 2-3 plain English sentences:
        1. What is this app doing?
        2. Is there anything concerning?
        3. Should the user be worried?
        """

        try:
            async with httpx.AsyncClient(timeout=20.0) as client:
                res = await client.post(OLLAMA_URL, json={
                    "model":   MODEL,
                    "prompt":  prompt,
                    "system":  system,
                    "stream":  False,
                    "options": {"temperature": 0.3}
                })
                data = res.json()
                return data.get("response", "").strip()
        except Exception as e:
            print(f"[AI EXPLAIN ERROR]: {e}")
            return self._rule_based_verdict(profile)

    def _rule_based_verdict(self, profile: AppProfile) -> str:
        if profile.risk_score == 0:
            return f"{profile.name} is behaving normally. No suspicious activity detected."
        elif profile.risk_score < 20:
            return f"{profile.name} has minor activity worth noting but nothing alarming."
        elif profile.risk_score < 50:
            return (
                f"{profile.name} is accessing sensitive areas of your system. "
                f"It has made {len(profile.network_calls)} network connections and "
                f"touched {len(profile.sensitive_hits)} sensitive files. Review recommended."
            )
        else:
            return (
                f"⚠️ {profile.name} shows high-risk behavior. "
                f"It spawned {len(profile.child_processes)} processes, "
                f"accessed sensitive files, and made suspicious network calls. "
                f"Consider blocking this app."
            )

    # ── AI Resolution ──────────────────────────────────────
    async def ai_resolve(self, profile: AppProfile, alert: dict) -> dict:
        if not self.ollama_available:
            return self._rule_based_resolution(profile, alert)

        system = """You are a personal security advisor.
        Explain issues simply. Give exact actionable steps.
        No jargon. Respond ONLY with valid JSON."""

        hits    = alert.get("sensitive_hits", [])
        network = alert.get("network_calls", [])

        prompt = f"""
        App: {profile.name}
        Risk Score: {profile.risk_score}/100
        Sensitive file hits: {len(hits)}
        Network connections: {len(network)}
        Issues found: {json.dumps(hits[:3])}
        Network: {json.dumps(network[:3])}

        Return ONLY this JSON:
        {{
            "issue": "one sentence: what is this app doing right now",
            "why_unusual": "one sentence: why this behavior is suspicious",
            "how_to_fix": [
                "exact step 1",
                "exact step 2",
                "exact step 3"
            ]
        }}

        Steps must be specific and actionable for a non-technical user.
        """

        try:
            async with httpx.AsyncClient(timeout=20.0) as client:
                res = await client.post(OLLAMA_URL, json={
                    "model":   MODEL,
                    "prompt":  prompt,
                    "system":  system,
                    "stream":  False,
                    "options": {"temperature": 0.2}
                })
                data     = res.json()
                response = data.get("response", "").strip()

            match = re.search(r'\{.*\}', response, re.DOTALL)
            if match:
                return json.loads(match.group())

        except Exception as e:
            print(f"[AI RESOLVE ERROR]: {e}")

        return self._rule_based_resolution(profile, alert)

    def _rule_based_resolution(self, profile: AppProfile, alert: dict) -> dict:
        hits    = alert.get("sensitive_hits", [])
        network = alert.get("network_calls", [])
        name    = profile.name

        if any("process" in h.get("type", "") for h in hits):
            return {
                "issue":       f"{name} is silently spawning system processes",
                "why_unusual": "Normal apps don't need to open PowerShell or CMD without you asking",
                "how_to_fix":  [
                    f"Open Task Manager and end {name}",
                    "Go to Settings → Apps and uninstall or update it",
                    "Run Windows Defender scan on the app folder",
                    "If it continues use SecondBrain to quarantine it"
                ]
            }
        elif network:
            ips = list(set(c["ip"] for c in network[:3]))
            return {
                "issue":       f"{name} is sending data to {', '.join(ips)}",
                "why_unusual": "This app is making more network calls than expected",
                "how_to_fix":  [
                    f"Open Windows Firewall and block {name} from internet access",
                    "Go to the app privacy settings and disable data sharing",
                    "Check if there is an update available for this app",
                    "If suspicious uninstall and reinstall from the official source"
                ]
            }
        elif hits:
            return {
                "issue":       f"{name} is reading your personal files without reason",
                "why_unusual": "This app has no business accessing your Documents or Desktop",
                "how_to_fix":  [
                    "Go to Settings → Privacy and Security → File System",
                    f"Find {name} and revoke its file access permission",
                    "Restart the app to apply changes",
                    "If it keeps happening consider uninstalling this app"
                ]
            }
        else:
            return {
                "issue":       f"{name} is showing unusual behavior patterns",
                "why_unusual": "Its activity does not match what a normal app should do",
                "how_to_fix":  [
                    "Restart the application",
                    "Check for updates on the official website",
                    "Run a quick scan with Windows Defender",
                    "Monitor it for another few minutes using SecondBrain"
                ]
            }

    # ── Main Monitor Loop ──────────────────────────────────
    def scan_all_processes(self):
        current_pids = set()

        for proc in psutil.process_iter(['pid', 'name', 'exe', 'status']):
            try:
                pid  = proc.pid
                name = proc.info['name'] or "unknown"
                exe  = proc.info['exe'] or ""

                current_pids.add(pid)

                if name.lower() in TRUSTED_APPS:
                    continue

                if pid == os.getpid():
                    continue

                if pid not in self.app_profiles:
                    self.app_profiles[pid] = AppProfile(pid, name, exe)
                    if pid not in self.known_pids:
                        self.known_pids.add(pid)
                        print(f"[MONITOR]: New app — {name} (PID {pid})")

                profile              = self.app_profiles[pid]
                profile.last_seen    = datetime.now().isoformat()

                self.check_file_access(proc, profile)
                self.check_network_activity(proc, profile)
                self.check_child_processes(proc, profile)
                self.check_permissions(proc, profile)

                self._maybe_alert(profile)

            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue

        dead_pids = set(self.app_profiles.keys()) - current_pids
        for pid in dead_pids:
            profile = self.app_profiles.pop(pid, None)
            if profile:
                self._save_profile_log(profile)

        self.stats["apps_monitored"] = len(self.app_profiles)

    def _maybe_alert(self, profile: AppProfile):
        if profile.risk_score < 30:
            return

        now  = time.time()
        last = self.alert_cooldown.get(profile.name, 0)

        if now - last < 300:
            return

        self.alert_cooldown[profile.name] = now
        self.stats["alerts_fired"] += 1

        if self.on_alert:
            self.on_alert({
                "type":           "privacy_alert",
                "app_name":       profile.name,
                "risk_score":     profile.risk_score,
                "sensitive_hits": profile.sensitive_hits,
                "network_calls":  profile.network_calls,
                "profile":        profile,
            })

    def _save_profile_log(self, profile: AppProfile):
        if profile.risk_score == 0:
            return
        try:
            filename = f"{profile.name}_{profile.pid}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
            path     = self.log_dir / filename
            with open(path, "w") as f:
                json.dump(profile.to_dict(), f, indent=2)
        except Exception as e:
            print(f"[LOG ERROR]: {e}")

    def get_top_risks(self, n: int = 5) -> list:
        profiles = list(self.app_profiles.values())
        profiles.sort(key=lambda p: p.risk_score, reverse=True)
        return [p.to_dict() for p in profiles[:n] if p.risk_score > 0]

    def get_stats(self) -> dict:
        return {
            **self.stats,
            "apps_monitored": len(self.app_profiles),
        }

    def start(self, loop: asyncio.AbstractEventLoop):
        self.running = True
        self.loop    = loop

        def _monitor():
            print("[PRIVACY]: Starting system-wide monitoring...")
            while self.running:
                try:
                    self.scan_all_processes()
                except Exception as e:
                    print(f"[MONITOR ERROR]: {e}")
                time.sleep(5)
            print("[PRIVACY]: Stopped")

        threading.Thread(target=_monitor, daemon=True).start()

        def _ai_loop():
            while self.running:
                time.sleep(60)
                try:
                    top = self.get_top_risks(3)
                    for app_dict in top:
                        pid = app_dict.get("pid")
                        if pid and pid in self.app_profiles:
                            profile = self.app_profiles[pid]
                            asyncio.run_coroutine_threadsafe(
                                self._explain_and_update(profile), loop
                            )
                except Exception as e:
                    print(f"[AI LOOP ERROR]: {e}")

        threading.Thread(target=_ai_loop, daemon=True).start()

    async def _explain_and_update(self, profile: AppProfile):
        verdict                  = await self.ai_explain(profile)
        profile.ai_verdict       = verdict
        profile.ai_verdict_time  = datetime.now().isoformat()
        print(f"[AI VERDICT]: {profile.name} — {verdict[:80]}...")

    def stop(self):
        self.running = False