import os
import sys
import winreg

APP_NAME = "SecondBrainOS"

def register_startup():
    try:
        exe  = os.path.abspath(sys.argv[0])
        py   = sys.executable
        cmd  = f'"{py}" "{exe}"'
        key  = winreg.OpenKey(
            winreg.HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Run",
            0, winreg.KEY_SET_VALUE
        )
        winreg.SetValueEx(key, APP_NAME, 0, winreg.REG_SZ, cmd)
        winreg.CloseKey(key)
        print(f"[STARTUP]: Registered — {cmd}")
        return True
    except Exception as e:
        print(f"[STARTUP ERROR]: {e}")
        return False

def unregister_startup():
    try:
        key = winreg.OpenKey(
            winreg.HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Run",
            0, winreg.KEY_SET_VALUE
        )
        winreg.DeleteValue(key, APP_NAME)
        winreg.CloseKey(key)
        print("[STARTUP]: Unregistered")
        return True
    except Exception as e:
        print(f"[STARTUP ERROR]: {e}")
        return False

def is_registered() -> bool:
    try:
        key = winreg.OpenKey(
            winreg.HKEY_CURRENT_USER,
            r"Software\Microsoft\Windows\CurrentVersion\Run",
            0, winreg.KEY_READ
        )
        winreg.QueryValueEx(key, APP_NAME)
        winreg.CloseKey(key)
        return True
    except Exception:
        return False