import os
import re
import json
import hashlib
import asyncio
import httpx
from datetime import datetime
from pathlib import Path

OLLAMA_URL = "http://localhost:11434/api/generate"
MODEL      = "llama3.2"

THREAT_PATTERNS = {
    "ransomware": [
        r"encrypt.*files", r"\.encrypt\(", r"AES.*encrypt",
        r"ransom", r"bitcoin.*payment", r"your files have been"
    ],
    "keylogger": [
        r"GetAsyncKeyState", r"SetWindowsHookEx", r"keyboard.*hook",
        r"pynput.*keyboard", r"keylog", r"on_press.*key"
    ],
    "reverse_shell": [
        r"socket.*connect.*\d+\.\d+\.\d+",
        r"subprocess.*shell.*True.*socket",
        r"os\.system.*bash.*-i",
        r"nc\s+-e\s+/bin",
        r"/bin/sh.*socket"
    ],
    "data_exfiltration": [
        r"requests\.post.*password",
        r"smtp.*sendmail.*os\.environ",
        r"upload.*credentials",
        r"send.*private.*key"
    ],
    "privilege_escalation": [
        r"sudo.*chmod.*777",
        r"os\.system.*sudo",
        r"ctypes.*windll.*ShellExecute.*runas"
    ],
    "obfuscation": [
        r"exec\(base64\.b64decode",
        r"eval\(.*decode",
        r"__import__\('os'\)",
        r"chr\(\d+\)\+chr\(\d+\)"
    ],
    "crypto_miner": [
        r"stratum\+tcp",
        r"xmrig", r"monero",
        r"mining.*pool",
        r"hashrate"
    ]
}

SAFE_EXTENSIONS = {
    ".txt", ".md", ".json", ".csv",
    ".png", ".jpg", ".jpeg", ".gif",
    ".ico", ".svg", ".mp3", ".mp4",
    ".pdf", ".docx", ".xlsx",
    ".tmp", ".temp", ".log"
}

SCAN_EXTENSIONS = {
    ".py", ".js", ".ts", ".jsx", ".tsx",
    ".sh", ".bat", ".ps1", ".rb", ".php",
    ".exe", ".dll", ".vbs", ".wsf"
}


class SecurityEngine:

    def __init__(self, ollama_available=True):
        self.ollama_available = ollama_available
        self.threat_log       = []

        # Directories
        self.secondbrain_dir  = Path(os.path.expanduser("~")) / ".secondbrain"
        self.secondbrain_dir.mkdir(parents=True, exist_ok=True)
        self.quarantine_dir   = self.secondbrain_dir / "quarantine"
        self.quarantine_dir.mkdir(parents=True, exist_ok=True)
        self.hash_db_path     = self.secondbrain_dir / "scanned_hashes.json"
        self.whitelist_path   = self.secondbrain_dir / "whitelist.json"

        # Auto-whitelist SecondBrain's own directory
        self.tray_dir = os.path.dirname(os.path.abspath(__file__))

        # Load persistent hash database and whitelist
        self.scanned_hashes = self._load_hashes()
        self.whitelist      = self._load_whitelist()

        print("[SECURITY]: Engine initialized")
        print(f"[SECURITY]: {len(self.scanned_hashes)} files already known")
        print(f"[SECURITY]: Quarantine → {self.quarantine_dir}")

    def _load_hashes(self) -> set:
        """Load previously scanned file hashes from disk"""
        try:
            if self.hash_db_path.exists():
                with open(self.hash_db_path, "r") as f:
                    data = json.load(f)
                print(f"[SECURITY]: Loaded {len(data)} known file hashes")
                return set(data)
        except Exception as e:
            print(f"[SECURITY]: Could not load hash db — {e}")
        return set()

    def _save_hashes(self):
        """Save scanned hashes to disk so they persist across restarts"""
        try:
            with open(self.hash_db_path, "w") as f:
                json.dump(list(self.scanned_hashes), f)
        except Exception as e:
            print(f"[SECURITY]: Could not save hash db — {e}")

    def _load_whitelist(self) -> set:
        """Load user-approved (whitelisted) file paths from disk"""
        try:
            if self.whitelist_path.exists():
                with open(self.whitelist_path, "r") as f:
                    data = json.load(f)
                print(f"[SECURITY]: Loaded {len(data)} whitelisted files")
                return set(data)
        except Exception as e:
            print(f"[SECURITY]: Could not load whitelist — {e}")
        return set()

    def _save_whitelist(self):
        """Persist whitelist to disk so Allow decisions survive restarts"""
        try:
            with open(self.whitelist_path, "w") as f:
                json.dump(list(self.whitelist), f)
        except Exception as e:
            print(f"[SECURITY]: Could not save whitelist — {e}")

    def should_scan(self, file_path: str) -> bool:
        if file_path in self.whitelist:
            return False
        ext = Path(file_path).suffix.lower()
        if ext in SAFE_EXTENSIONS:
            return False
        if ".secondbrain" in file_path:
            return False
        if "quarantine" in file_path:
            return False
        if not os.path.exists(file_path):
            return False
        # Don't scan SecondBrain's own files
        if file_path.startswith(self.tray_dir):
            return False
        # Skip VS Code internal files
        if "python-languageserver" in file_path:
            return False
        if ".vscode" in file_path:
            return False
        return True

    def get_file_hash(self, file_path: str) -> str:
        try:
            with open(file_path, "rb") as f:
                return hashlib.sha256(f.read()).hexdigest()
        except Exception:
            return ""

    def pattern_scan(self, content: str) -> dict:
        found = {}
        for threat_type, patterns in THREAT_PATTERNS.items():
            matches = []
            for pattern in patterns:
                if re.search(pattern, content, re.IGNORECASE):
                    matches.append(pattern)
            if matches:
                found[threat_type] = matches
        return found

    async def ai_classify(self, file_path: str, content: str,
                           pattern_hits: dict) -> dict:
        if not self.ollama_available:
            if pattern_hits:
                return {
                    "threat_level": "HIGH",
                    "threat_types": list(pattern_hits.keys()),
                    "explanation":  (
                        f"Suspicious patterns detected: "
                        f"{', '.join(pattern_hits.keys())}. "
                        f"Manual review recommended."
                    ),
                    "should_block": True,
                    "confidence":   0.7
                }
            return {
                "threat_level": "NONE",
                "should_block": False,
                "confidence":   0.9
            }

        system = """You are a cybersecurity expert analyzing files for threats.
        Respond ONLY with a valid JSON object. No explanation. No markdown."""

        prompt = f"""
        Analyze this file for security threats:

        File: {file_path}
        Suspicious patterns found: {json.dumps(pattern_hits) if pattern_hits else "none"}

        File content (first 1500 chars):
        {content[:1500]}

        Return ONLY this JSON:
        {{
            "threat_level": "NONE or LOW or MEDIUM or HIGH or CRITICAL",
            "threat_types": ["list of threats found"],
            "explanation": "plain English explanation in max 3 sentences",
            "should_block": true or false,
            "confidence": 0.95
        }}

        Be conservative. Only flag HIGH or CRITICAL if very confident.
        """

        try:
            async with httpx.AsyncClient(timeout=30.0) as client:
                res      = await client.post(OLLAMA_URL, json={
                    "model":   MODEL,
                    "prompt":  prompt,
                    "system":  system,
                    "stream":  False,
                    "options": {"temperature": 0.1}
                })
                data     = res.json()
                response = data.get("response", "").strip()

            match = re.search(r'\{.*\}', response, re.DOTALL)
            if match:
                return json.loads(match.group())

        except Exception as e:
            print(f"[AI ERROR]: {e}")

        if pattern_hits:
            return {
                "threat_level": "HIGH",
                "threat_types": list(pattern_hits.keys()),
                "explanation":  (
                    f"Suspicious patterns detected: "
                    f"{', '.join(pattern_hits.keys())}. "
                    f"AI unavailable — pattern match only."
                ),
                "should_block": True,
                "confidence":   0.7
            }

        return {
            "threat_level": "NONE",
            "should_block": False,
            "confidence":   0.9
        }

    async def scan_file(self, file_path: str) -> dict:
        """
        Full scan pipeline:
        1. Check if needs scanning
        2. Hash check — if hash known and file unchanged, skip silently
        3. Pattern scan (fast)
        4. AI classification (thorough)
        5. Save hash to persistent db
        """
        if not self.should_scan(file_path):
            return {"threat_level": "NONE", "should_block": False, "skipped": True}

        file_hash = self.get_file_hash(file_path)

        # File already scanned and unchanged — silent skip
        if file_hash and file_hash in self.scanned_hashes:
            return {"threat_level": "NONE", "should_block": False, "cached": True}

        try:
            with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                content = f.read()
        except Exception as e:
            return {"threat_level": "NONE", "should_block": False, "error": str(e)}

        if not content.strip():
            # Still mark empty files as known
            if file_hash:
                self.scanned_hashes.add(file_hash)
                self._save_hashes()
            return {"threat_level": "NONE", "should_block": False}

        pattern_hits = self.pattern_scan(content)

        ext = Path(file_path).suffix.lower()
        if pattern_hits or ext in [".exe", ".dll", ".bat", ".ps1", ".sh"]:
            result = await self.ai_classify(file_path, content, pattern_hits)
        else:
            result = {
                "threat_level": "NONE",
                "should_block": False,
                "explanation":  "Clean — no suspicious patterns detected",
                "confidence":   0.95
            }

        # Save hash to persistent db — won't alert on this file again
        # unless its content changes
        if file_hash:
            self.scanned_hashes.add(file_hash)
            self._save_hashes()

        result["file_path"]  = file_path
        result["scanned_at"] = datetime.now().isoformat()
        result["file_hash"]  = file_hash

        if result.get("threat_level", "NONE") != "NONE":
            self.threat_log.append(result)
            print(f"[THREAT]: {result['threat_level']} — {file_path}")
        else:
            print(f"[CLEAN]: {file_path}")

        return result

    def quarantine_file(self, file_path: str) -> dict:
        try:
            filename = os.path.basename(file_path)
            dest     = self.quarantine_dir / f"{filename}.quarantined"
            os.rename(file_path, dest)
            print(f"[QUARANTINE]: {file_path} → {dest}")
            return {"success": True, "quarantine_path": str(dest)}
        except Exception as e:
            return {"success": False, "error": str(e)}

    def whitelist_file(self, file_path: str):
        self.whitelist.add(file_path)
        h = self.get_file_hash(file_path)
        if h:
            self.scanned_hashes.add(h)
            self._save_hashes()
        self._save_whitelist()
        print(f"[WHITELIST]: {file_path}")

    def get_threat_log(self) -> list:
        return self.threat_log

    async def ai_interpret_sandbox(self, file_path: str, sandbox_output: str) -> dict:
        """
        Interprets raw sandbox output and gives a plain-English verdict:
        SAFE / SUSPICIOUS / DANGEROUS with a simple explanation.
        Falls back to rule-based if Ollama is unavailable.
        """
        # Rule-based fallback
        def rule_based() -> dict:
            output_lower = sandbox_output.lower()
            danger_signs = [
                "traceback", "exception", "error", "permission denied",
                "cannot", "failed", "killed", "segfault", "virus",
                "malware", "encrypt", "ransom", "socket", "connect",
                "wget", "curl", "download", "exec", "eval"
            ]
            safe_signs = [
                "no output", "file info", "size:", "mode:", "format:",
                "archive contains", "document preview"
            ]

            hits = [s for s in danger_signs if s in output_lower]
            safe = [s for s in safe_signs   if s in output_lower]

            if not sandbox_output.strip() or safe:
                return {
                    "verdict":     "✅ SAFE",
                    "color":       "safe",
                    "explanation": "The file ran without producing any suspicious output. No dangerous behaviour detected.",
                    "recommendation": "This file appears safe to open normally."
                }
            elif len(hits) >= 3:
                return {
                    "verdict":     "🚨 DANGEROUS",
                    "color":       "danger",
                    "explanation": f"Multiple suspicious indicators found: {', '.join(hits[:4])}. This file may be malicious.",
                    "recommendation": "Do NOT open this file. Consider deleting it."
                }
            elif hits:
                return {
                    "verdict":     "⚠️ SUSPICIOUS",
                    "color":       "warning",
                    "explanation": f"Some concerning output detected: {', '.join(hits[:3])}. Could be a buggy file or something worse.",
                    "recommendation": "Proceed with caution. Only open if you trust the source."
                }
            else:
                return {
                    "verdict":     "✅ SAFE",
                    "color":       "safe",
                    "explanation": "No suspicious patterns found in the sandbox output.",
                    "recommendation": "This file appears safe to open normally."
                }

        if not self.ollama_available:
            return rule_based()

        system = """You are a security analyst interpreting sandbox execution output.
        Be concise and speak to a non-technical user. Respond ONLY with valid JSON."""

        prompt = f"""
        A file was executed in an isolated Docker sandbox. Analyse the output and give a verdict.

        File: {os.path.basename(file_path)}
        Sandbox output:
        {sandbox_output[:2000]}

        Return ONLY this JSON (no markdown, no explanation outside JSON):
        {{
            "verdict": "SAFE or SUSPICIOUS or DANGEROUS",
            "explanation": "2-3 plain English sentences explaining what the file did and why it is or isn't safe",
            "recommendation": "one sentence telling the user exactly what to do"
        }}

        Be conservative — only say DANGEROUS if you are confident.
        Tracebacks and errors from trying to run the file in Linux are NOT automatically dangerous.
        """

        try:
            async with httpx.AsyncClient(timeout=30.0) as client:
                res = await client.post(OLLAMA_URL, json={
                    "model":   MODEL,
                    "prompt":  prompt,
                    "system":  system,
                    "stream":  False,
                    "options": {"temperature": 0.1}
                })
                data     = res.json()
                response = data.get("response", "").strip()

            match = re.search(r'\{.*\}', response, re.DOTALL)
            if match:
                parsed  = json.loads(match.group())
                verdict = parsed.get("verdict", "SUSPICIOUS").upper()
                emoji   = "✅" if verdict == "SAFE" else "🚨" if verdict == "DANGEROUS" else "⚠️"
                color   = "safe" if verdict == "SAFE" else "danger" if verdict == "DANGEROUS" else "warning"
                return {
                    "verdict":        f"{emoji} {verdict}",
                    "color":          color,
                    "explanation":    parsed.get("explanation",    "No explanation provided."),
                    "recommendation": parsed.get("recommendation", "Use your judgement."),
                }
        except Exception as e:
            print(f"[AI SANDBOX ERROR]: {e}")

        return rule_based()

    def get_stats(self) -> dict:
        return {
            "total_scanned":    len(self.scanned_hashes),
            "threats_detected": len(self.threat_log),
            "quarantined":      len(list(self.quarantine_dir.glob("*.quarantined"))),
            "whitelisted":      len(self.whitelist),
        }