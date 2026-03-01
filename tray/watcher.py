import os
import threading
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

WATCH_DIRS = [
    os.path.expanduser("~\\Downloads"),
    os.path.expanduser("~\\Desktop"),
    os.path.expanduser("~\\Documents"),
    os.path.expanduser("~\\AppData\\Local\\Temp"),
]

class SystemWatchHandler(FileSystemEventHandler):

    def __init__(self, on_file_change):
        self.on_file_change = on_file_change
        self._processing    = set()

    def on_created(self, event):
        if not event.is_directory:
            self._handle(event.src_path, "created")

    def on_modified(self, event):
        if not event.is_directory:
            self._handle(event.src_path, "modified")

    def _handle(self, path: str, event_type: str):
        if path in self._processing:
            return
        self._processing.add(path)
        # Debounce — wait 1.5 seconds before scanning
        # prevents multiple events for same file
        threading.Timer(
            1.5,
            self._process,
            args=(path, event_type)
        ).start()

    def _process(self, path: str, event_type: str):
        try:
            print(f"[WATCHER HIT]: {event_type} — {path}")
            self.on_file_change(path, event_type)
        finally:
            self._processing.discard(path)


class SystemWatcher:

    def __init__(self, on_file_change):
        self.on_file_change = on_file_change
        self.observer       = Observer()
        self.watching       = []

    def start(self):
        handler = SystemWatchHandler(self.on_file_change)
        for watch_dir in WATCH_DIRS:
            if not os.path.exists(watch_dir):
                continue
            if not os.access(watch_dir, os.R_OK):
                print(f"[WATCHER SKIP]: No permission — {watch_dir}")
                continue
            try:
                self.observer.schedule(handler, watch_dir, recursive=True)
                self.watching.append(watch_dir)
                print(f"[WATCHER]: Monitoring {watch_dir}")
            except Exception as e:
                print(f"[WATCHER ERROR]: {watch_dir} — {e}")

        if not self.watching:
            print("[WATCHER ERROR]: No directories could be watched")
            return

        self.observer.start()
        print(f"[WATCHER]: Watching {len(self.watching)} directories")

    def stop(self):
        self.observer.stop()
        self.observer.join()
        print("[WATCHER]: Stopped")

    def add_directory(self, path: str):
        if os.path.exists(path) and path not in self.watching:
            if not os.access(path, os.R_OK):
                print(f"[WATCHER SKIP]: No permission — {path}")
                return
            handler = SystemWatchHandler(self.on_file_change)
            self.observer.schedule(handler, path, recursive=True)
            self.watching.append(path)
            print(f"[WATCHER]: Added {path}")