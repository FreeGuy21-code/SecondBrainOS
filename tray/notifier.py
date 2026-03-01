import subprocess
import threading
import ctypes
import os

MB_OK              = 0x00000000
MB_YESNOCANCEL     = 0x00000003
MB_YESNO           = 0x00000004
MB_ICONWARNING     = 0x00000030
MB_ICONERROR       = 0x00000010
MB_ICONINFORMATION = 0x00000040
MB_SYSTEMMODAL     = 0x00001000
MB_TOPMOST         = 0x00040000

IDYES    = 6
IDNO     = 7
IDCANCEL = 2

class ThreatNotifier:

    def __init__(self, on_block=None, on_sandbox=None, on_allow=None):
        self.on_block   = on_block
        self.on_sandbox = on_sandbox
        self.on_allow   = on_allow

    def notify(self, title: str, message: str):
        try:
            title   = title.replace('"', "'")
            message = message.replace('"', "'")
            ps = f'''
            Add-Type -AssemblyName System.Windows.Forms
            $n = New-Object System.Windows.Forms.NotifyIcon
            $n.Icon = [System.Drawing.SystemIcons]::Warning
            $n.Visible = $true
            $n.ShowBalloonTip(8000, "{title}", "{message}", [System.Windows.Forms.ToolTipIcon]::Warning)
            Start-Sleep -Seconds 9
            $n.Dispose()
            '''
            subprocess.Popen(
                ["powershell", "-WindowStyle", "Hidden", "-Command", ps],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL
            )
        except Exception as e:
            print(f"[NOTIFY ERROR]: {e}")

    def show_download_intercept(self, file_path: str,
                                 scan_result: dict,
                                 on_sandbox, on_open, on_delete):
        """
        Intercept popup for every new downloaded file.
        Shows content preview + sandbox option before user can open it.
        """
        def _show():
            filename = os.path.basename(file_path)
            warnings = scan_result.get("warnings", [])
            links    = scan_result.get("links",    [])
            embedded = scan_result.get("embedded", [])
            size_kb  = scan_result.get("size_kb",  0)
            ftype    = scan_result.get("file_type", "unknown")
            ai_sum   = scan_result.get("ai_summary", None)

            # AI summary block
            if ai_sum:
                summary_block = (
                    f"🧠 AI SUMMARY\n"
                    f"  {ai_sum.get('one_liner', '')}\n\n"
                    f"  {ai_sum.get('summary', '')}\n"
                )
                highlights = ai_sum.get("highlights", [])
                if highlights:
                    summary_block += "\n".join(f"  • {h}" for h in highlights) + "\n"
                summary_block += "\n"
            else:
                summary_block = ""

            # Risk summary
            risk_lines = []
            if warnings:
                for w in warnings[:3]:
                    risk_lines.append(f"  ⚠️  {w}")
            if links:
                risk_lines.append(f"  🔗  Contains {len(links)} links")
            if embedded:
                risk_lines.append(f"  📦  Contains {len(embedded)} embedded files")

            risk_str = (
                "\n".join(risk_lines)
                if risk_lines else
                "  ✅  No obvious threats detected"
            )

            msg = (
                f"NEW FILE INTERCEPTED\n\n"
                f"File:   {filename}\n"
                f"Type:   {ftype.upper()}\n"
                f"Size:   {size_kb} KB\n\n"
                f"{summary_block}"
                f"Security Analysis:\n"
                f"{risk_str}\n\n"
                f"⚠️  File has NOT been opened yet.\n"
                f"All analysis ran locally. Your data never left this machine.\n\n"
                f"What do you want to do?"
            )

            # First popup — show analysis
            ctypes.windll.user32.MessageBoxW(
                0,
                msg,
                f"SecondBrain OS — File Intercepted: {filename}",
                MB_OK | MB_ICONWARNING | MB_TOPMOST | MB_SYSTEMMODAL
            )

            # Second popup — choose action
            choice_msg = (
                f"Choose what to do with:\n{filename}\n\n"
                f"YES    → 🐳 Open safely in sandbox first\n"
                f"NO     → ✅ Open normally (I trust this file)\n"
                f"CANCEL → 🗑️  Delete this file\n"
            )

            result = ctypes.windll.user32.MessageBoxW(
                0,
                choice_msg,
                "SecondBrain OS — Choose Action",
                MB_YESNOCANCEL | MB_ICONWARNING | MB_TOPMOST | MB_SYSTEMMODAL
            )

            if result == IDYES:
                if on_sandbox: on_sandbox(file_path)
            elif result == IDNO:
                if on_open: on_open(file_path)
            elif result == IDCANCEL:
                if on_delete: on_delete(file_path)

        threading.Thread(target=_show, daemon=True).start()

    def show_threat_popup(self, threat: dict):
        def _show():
            file_path   = threat.get("file_path",   "Unknown")
            level       = threat.get("threat_level", "HIGH")
            explanation = threat.get("explanation",  "Threat detected")
            types       = ", ".join(threat.get("threat_types", [])) or "Unknown"

            details = (
                f"THREAT DETECTED\n\n"
                f"File:   {os.path.basename(file_path)}\n"
                f"Path:   {file_path}\n"
                f"Level:  {level}\n"
                f"Type:   {types}\n\n"
                f"AI Analysis:\n{explanation}\n\n"
                f"Click OK to choose what to do next."
            )

            ctypes.windll.user32.MessageBoxW(
                0, details,
                f"SecondBrain OS — {level} Threat",
                MB_OK | MB_ICONWARNING | MB_TOPMOST | MB_SYSTEMMODAL
            )

            choice_msg = (
                f"What should SecondBrain do?\n\n"
                f"File: {os.path.basename(file_path)}\n\n"
                f"YES    → Block and Quarantine\n"
                f"NO     → Run in Docker Sandbox\n"
                f"CANCEL → Allow (trust this file)\n"
            )

            result = ctypes.windll.user32.MessageBoxW(
                0, choice_msg,
                "SecondBrain OS — Choose Action",
                MB_YESNOCANCEL | MB_ICONWARNING | MB_TOPMOST | MB_SYSTEMMODAL
            )

            if result == IDYES:
                if self.on_block:    self.on_block(threat)
            elif result == IDNO:
                if self.on_sandbox:  self.on_sandbox(threat)
            elif result == IDCANCEL:
                if self.on_allow:    self.on_allow(threat)

        threading.Thread(target=_show, daemon=True).start()

    def show_sandbox_output(self, output: str, file_path: str, verdict: dict = None):
        def _show():
            filename = os.path.basename(file_path)
            display  = output[:800] + "..." if len(output) > 800 else output

            if verdict:
                v      = verdict.get("verdict",        "⚠️ UNKNOWN")
                expl   = verdict.get("explanation",    "No analysis available.")
                rec    = verdict.get("recommendation", "Use your judgement.")
                verdict_block = (
                    f"━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n"
                    f"VERDICT:  {v}\n"
                    f"━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n\n"
                    f"What happened:\n{expl}\n\n"
                    f"What to do:\n{rec}\n\n"
                )
            else:
                verdict_block = "AI verdict unavailable.\n\n"

            raw_block = (
                f"── Raw sandbox output ──\n"
                f"{display if display.strip() else 'No output produced.'}\n\n"
            )

            msg = (
                f"SANDBOX REPORT — {filename}\n\n"
                f"Executed in isolated Linux container.\n"
                f"Your real system was never touched.\n\n"
                f"{verdict_block}"
                f"{raw_block}"
                f"The container has been destroyed."
            )

            icon = MB_ICONERROR if verdict and "DANGEROUS" in verdict.get("verdict","") \
                   else MB_ICONWARNING if verdict and "SUSPICIOUS" in verdict.get("verdict","") \
                   else MB_ICONINFORMATION

            ctypes.windll.user32.MessageBoxW(
                0, msg,
                f"SecondBrain OS — Sandbox Report: {verdict.get('verdict','') if verdict else ''}",
                MB_OK | icon | MB_TOPMOST
            )
        threading.Thread(target=_show, daemon=True).start()

    def show_privacy_popup(self, app_name: str, risk_score: int, profile):
        def _show():
            verdict   = profile.ai_verdict or "Analysis pending..."
            sensitive = profile.sensitive_hits[:3]
            network   = profile.network_calls[:3]
            processes = profile.child_processes[:3]

            details = []
            if sensitive:
                details.append(f"Sensitive files touched: {len(profile.sensitive_hits)}")
            if network:
                ips = ", ".join(set(c["ip"] for c in network))
                details.append(f"Connecting to: {ips}")
            if processes:
                names = ", ".join(set(p["name"] for p in processes))
                details.append(f"Child processes: {names}")

            bullet_points = (
                "\n".join(f"  - {d}" for d in details)
                if details else "  - No suspicious activity logged yet"
            )

            msg = (
                f"PRIVACY REPORT — {app_name}\n\n"
                f"Risk Score: {risk_score}/100\n\n"
                f"What this app is doing:\n"
                f"{bullet_points}\n\n"
                f"AI Analysis:\n{verdict}\n\n"
                f"Click OK to dismiss."
            )

            ctypes.windll.user32.MessageBoxW(
                0, msg,
                f"SecondBrain OS — {app_name} Privacy Report",
                MB_OK | MB_ICONINFORMATION | MB_TOPMOST
            )

        threading.Thread(target=_show, daemon=True).start()

    def show_resolution_popup(self, app_name: str, issue: str,
                               why_unusual: str, how_to_fix: list):
        def _show():
            steps = "\n".join(
                f"  {i+1}. {step}" for i, step in enumerate(how_to_fix)
            )
            msg = (
                f"SECURITY ADVISOR — {app_name}\n\n"
                f"WHAT IS HAPPENING:\n"
                f"  {issue}\n\n"
                f"WHY THIS IS UNUSUAL:\n"
                f"  {why_unusual}\n\n"
                f"HOW TO FIX IT:\n"
                f"{steps}\n\n"
                f"Click OK once you have resolved this."
            )
            ctypes.windll.user32.MessageBoxW(
                0, msg,
                "SecondBrain OS — How to Fix",
                MB_OK | MB_ICONINFORMATION | MB_TOPMOST
            )
        threading.Thread(target=_show, daemon=True).start()