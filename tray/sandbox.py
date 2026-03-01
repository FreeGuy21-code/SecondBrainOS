import docker
import os
import time
import threading
from pathlib import Path

class Sandbox:

    TIMEOUT_SECONDS = 45

    IMAGES = {
        "python":  "python:3.11-slim",
        "node":    "node:18-slim",
        "default": "ubuntu:22.04",
    }

    def __init__(self):
        self.client   = None
        self._lock    = threading.Lock()
        self._connect()  # Try to connect at startup
        print("[SANDBOX]: Initialized")

    def _connect(self) -> bool:
        """Try to connect to Docker. Returns True on success."""
        try:
            client = docker.from_env()
            client.ping()
            with self._lock:
                self.client = client
            print("[SANDBOX]: Docker connected")
            return True
        except Exception as e:
            print(f"[SANDBOX]: Docker not available — {type(e).__name__}: {e}")
            with self._lock:
                self.client = None
            return False

    def is_available(self) -> bool:
        """
        Check if Docker is available.
        If we already have a client, do a quick ping to verify it's still alive.
        If not, try to connect once (no long retries — avoids blocking UI).
        """
        with self._lock:
            client = self.client

        if client is not None:
            try:
                client.ping()
                return True
            except Exception:
                # Client went stale, try to reconnect
                pass

        return self._connect()

    def run_file(self, file_path: str) -> dict:
        if not self.is_available():
            return {"success": False, "output": "", "error": "Docker not available — ensure Docker Desktop is running"}
        ext     = Path(file_path).suffix.lower()
        handler = self._get_handler(ext)
        return handler(file_path)

    def _get_handler(self, ext: str):
        handlers = {
            ".py":   self._run_python,
            ".js":   self._run_node,
            ".sh":   self._run_shell,
            ".rb":   self._run_ruby,
            ".php":  self._run_php,
            ".exe":  self._run_executable,
            ".bat":  self._run_batch,
            ".pdf":  self._preview_document,
            ".docx": self._preview_document,
            ".xlsx": self._preview_document,
            ".pptx": self._preview_document,
            ".zip":  self._inspect_archive,
            ".rar":  self._inspect_archive,
            ".7z":   self._inspect_archive,
            ".png":  self._inspect_image,
            ".jpg":  self._inspect_image,
            ".jpeg": self._inspect_image,
        }
        return handlers.get(ext, self._generic_inspect)

    def _docker_run(self, image: str, command: str,
                    file_path: str, extra_volumes: dict = None) -> dict:
        with self._lock:
            client = self.client
        if client is None:
            return {"success": False, "output": "", "error": "Docker client not connected"}
        try:
            self._ensure_image(image, client)

            volumes = {
                os.path.dirname(os.path.abspath(file_path)): {
                    "bind": "/sandbox",
                    "mode": "ro"
                }
            }
            if extra_volumes:
                volumes.update(extra_volumes)

            output = client.containers.run(
                image,
                command          = command,
                volumes          = volumes,
                network_disabled = True,
                read_only        = True,
                mem_limit        = "256m",
                cpu_period       = 100000,
                cpu_quota        = 50000,
                remove           = True,
                detach           = False,
                stdout           = True,
                stderr           = True,
            )

            result = output.decode("utf-8") if isinstance(output, bytes) else str(output)
            return {"success": True, "output": result[:8000], "error": None}

        except Exception as e:
            return {"success": False, "output": "", "error": str(e)}

    def _ensure_image(self, image: str, client=None):
        if client is None:
            with self._lock:
                client = self.client
        if client is None:
            return
        try:
            client.images.get(image)
        except docker.errors.ImageNotFound:
            print(f"[SANDBOX]: Pulling {image}...")
            client.images.pull(image)

    def _run_python(self, file_path: str) -> dict:
        return self._docker_run(
            self.IMAGES["python"],
            f"python /sandbox/{os.path.basename(file_path)}",
            file_path
        )

    def _run_node(self, file_path: str) -> dict:
        return self._docker_run(
            self.IMAGES["node"],
            f"node /sandbox/{os.path.basename(file_path)}",
            file_path
        )

    def _run_shell(self, file_path: str) -> dict:
        return self._docker_run(
            self.IMAGES["default"],
            f"bash /sandbox/{os.path.basename(file_path)}",
            file_path
        )

    def _run_ruby(self, file_path: str) -> dict:
        return self._docker_run(
            "ruby:3.2-slim",
            f"ruby /sandbox/{os.path.basename(file_path)}",
            file_path
        )

    def _run_php(self, file_path: str) -> dict:
        return self._docker_run(
            "php:8.2-cli",
            f"php /sandbox/{os.path.basename(file_path)}",
            file_path
        )

    def _run_executable(self, file_path: str) -> dict:
        return self._docker_run(
            self.IMAGES["default"],
            f'bash -c "strings /sandbox/{os.path.basename(file_path)} | head -100"',
            file_path
        )

    def _run_batch(self, file_path: str) -> dict:
        return self._docker_run(
            self.IMAGES["default"],
            f"cat /sandbox/{os.path.basename(file_path)}",
            file_path
        )

    def _preview_document(self, file_path: str) -> dict:
        filename = os.path.basename(file_path)
        ext      = Path(file_path).suffix.lower()

        if ext == ".pdf":
            cmd = (
                f'bash -c "pip install pymupdf -q && python3 -c \\"'
                f'import fitz; '
                f'doc=fitz.open(\\\"/sandbox/{filename}\\\"); '
                f'text=\\\"\\\".join([p.get_text() for p in doc]); '
                f'print(text[:3000])\\"" '
            )
            return self._docker_run(self.IMAGES["python"], cmd, file_path)

        return {
            "success": True,
            "output":  f"Document preview for {filename} complete.",
            "error":   None
        }

    def _inspect_archive(self, file_path: str) -> dict:
        filename = os.path.basename(file_path)
        ext      = Path(file_path).suffix.lower()

        if ext == ".zip":
            cmd = (
                f"python3 -c \""
                f"import zipfile; "
                f"z=zipfile.ZipFile('/sandbox/{filename}'); "
                f"print('Files in archive:'); "
                f"[print(n) for n in z.namelist()]; "
                f"z.close()\""
            )
        else:
            cmd = f"ls -la /sandbox/"

        return self._docker_run(self.IMAGES["python"], cmd, file_path)

    def _inspect_image(self, file_path: str) -> dict:
        filename = os.path.basename(file_path)
        cmd = (
            f'bash -c "pip install pillow -q && python3 -c \\"'
            f'from PIL import Image; '
            f'img=Image.open(\\\"/sandbox/{filename}\\\"); '
            f'print(f\\\"Size: {{img.size}}\\\"); '
            f'print(f\\\"Mode: {{img.mode}}\\\"); '
            f'print(f\\\"Format: {{img.format}}\\\"); '
            f'print(f\\\"Info keys: {{list(img.info.keys())}}\\\")\\""'
        )
        return self._docker_run(self.IMAGES["python"], cmd, file_path)

    def _generic_inspect(self, file_path: str) -> dict:
        filename = os.path.basename(file_path)
        cmd = (
            f'bash -c "'
            f'echo File: {filename}; '
            f'ls -lh /sandbox/{filename}; '
            f'strings /sandbox/{filename} | head -50"'
        )
        return self._docker_run(self.IMAGES["default"], cmd, file_path)