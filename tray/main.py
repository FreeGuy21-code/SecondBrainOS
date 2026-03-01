import sys
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

def check_dependencies():
    missing = []
    try: import pystray
    except ImportError: missing.append("pystray")
    try: import PIL
    except ImportError: missing.append("pillow")
    try: import watchdog
    except ImportError: missing.append("watchdog")
    try: import psutil
    except ImportError: missing.append("psutil")
    try: import docker
    except ImportError: missing.append("docker")
    try: import httpx
    except ImportError: missing.append("httpx")
    if missing:
        print(f"[ERROR]: Missing: {', '.join(missing)}")
        print(f"[FIX]:   pip install {' '.join(missing)}")
        sys.exit(1)

def check_ollama():
    import httpx
    try:
        res = httpx.get("http://localhost:11434", timeout=3)
        if "Ollama" in res.text:
            print("[OK]: Ollama running")
            return True
    except Exception:
        pass
    print("[WARNING]: Ollama not running — AI classification disabled")
    print("[FIX]:     Run 'ollama serve' in a separate terminal")
    return False

def check_docker():
    try:
        import docker
        import time
        
        # Try a few times since Docker Desktop may be starting up
        for attempt in range(3):
            try:
                client = docker.from_env()
                client.ping()
                print("[OK]: Docker running")
                return True
            except Exception as e:
                if attempt < 2:
                    print(f"[DEBUG]: Retry {attempt + 1}/3 - Docker not responding yet, waiting...")
                    time.sleep(1)
                else:
                    print(f"[WARNING]: Docker not running — sandbox disabled")
                    print(f"[DEBUG]: {type(e).__name__}: {e}")
                    print("[FIX]:     Start Docker Desktop")
                    return False
    except Exception as e:
        print(f"[WARNING]: Docker not running — sandbox disabled")
        print(f"[DEBUG]: {type(e).__name__}: {e}")
        print("[FIX]:     Start Docker Desktop")
        return False

def print_banner():
    print("""
╔══════════════════════════════════════════════╗
║          SecondBrain OS  v2.0                ║
║      AI-Powered Security Guardian            ║
║                                              ║
║  Watching system files in real time          ║
║  AI threat classification via Ollama         ║
║  Docker sandbox for safe execution           ║
║  100% local — nothing leaves your machine    ║
╚══════════════════════════════════════════════╝
    """)

if __name__ == "__main__":
    print_banner()
    print("[BOOT]: Checking dependencies...")
    check_dependencies()
    print("[OK]: All dependencies found")
    print("[BOOT]: Checking services...")
    ollama_ok = check_ollama()
    docker_ok = check_docker()

    from tray_app import SecondBrainTray

    print("[BOOT]: Starting SecondBrain OS...")
    print("[BOOT]: Look for the icon in your system tray (bottom right)")
    print("[BOOT]: Right-click the tray icon for options")
    print("[BOOT]: Press Ctrl+C here to exit\n")

    try:
        app = SecondBrainTray(
            ollama_available=ollama_ok,
            docker_available=docker_ok
        )
        app.run()
    except KeyboardInterrupt:
        print("\n[EXIT]: SecondBrain OS stopped")
        sys.exit(0)
    except Exception as e:
        print(f"[FATAL]: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)