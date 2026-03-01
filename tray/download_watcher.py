import os
import threading
from pathlib import Path
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

DOWNLOAD_DIRS = [
    os.path.expanduser("~\\Downloads"),
    os.path.expanduser("~\\Desktop"),
]

INTERCEPT_EXTENSIONS = {
    ".pdf", ".docx", ".xlsx", ".pptx", ".doc", ".xls",
    ".zip", ".rar", ".7z", ".tar", ".gz",
    ".exe", ".msi", ".dll", ".bat", ".ps1",
    ".py", ".js", ".vbs", ".sh", ".rb", ".php",
    ".png", ".jpg", ".jpeg", ".gif", ".bmp",
    ".mp3", ".mp4", ".avi", ".mkv",
}

INCOMPLETE_EXTENSIONS = {
    ".crdownload", ".part", ".download", ".tmp", ".temp",
}


class DownloadHandler(FileSystemEventHandler):

    def __init__(self, on_new_file):
        self.on_new_file = on_new_file
        self._seen       = set()
        self._processing = set()

    def on_created(self, event):
        if not event.is_directory:
            self._handle(event.src_path)

    def on_moved(self, event):
        if not event.is_directory:
            self._handle(event.dest_path)

    def _handle(self, path: str):
        ext = Path(path).suffix.lower()
        if ext in INCOMPLETE_EXTENSIONS:
            return
        if ext not in INTERCEPT_EXTENSIONS:
            return
        if path in self._seen:
            return
        if path in self._processing:
            return
        self._processing.add(path)
        self._seen.add(path)
        threading.Timer(2.0, self._process, args=(path,)).start()

    def _process(self, path: str):
        try:
            if os.path.exists(path):
                print(f"[DOWNLOAD]: Intercepted — {path}")
                self.on_new_file(path)
        finally:
            self._processing.discard(path)


class DownloadWatcher:

    def __init__(self, on_new_file):
        self.on_new_file = on_new_file
        self.observer    = Observer()
        self.watching    = []

    def start(self):
        handler = DownloadHandler(on_new_file=self.on_new_file)
        for directory in DOWNLOAD_DIRS:
            if os.path.exists(directory):
                try:
                    self.observer.schedule(handler, directory, recursive=False)
                    self.watching.append(directory)
                    print(f"[DOWNLOAD WATCHER]: Monitoring {directory}")
                except Exception as e:
                    print(f"[DOWNLOAD WATCHER ERROR]: {directory} — {e}")
        self.observer.start()
        print(f"[DOWNLOAD WATCHER]: Active on {len(self.watching)} directories")

    def stop(self):
        self.observer.stop()
        self.observer.join()
        print("[DOWNLOAD WATCHER]: Stopped")