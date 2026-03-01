import ctypes
import ctypes.wintypes as wintypes
import threading
import time
from datetime import datetime

# ── Win32 constants ───────────────────────────────────────
WS_EX_TOPMOST      = 0x00000008
WS_EX_TOOLWINDOW   = 0x00000080
WS_EX_LAYERED      = 0x00080000
WS_EX_NOACTIVATE   = 0x08000000

WS_POPUP           = 0x80000000
WS_VISIBLE         = 0x10000000

CS_HREDRAW         = 0x0002
CS_VREDRAW         = 0x0001

WM_PAINT           = 0x000F
WM_DESTROY         = 0x0002
WM_TIMER           = 0x0113
WM_NCHITTEST       = 0x0084
HTCAPTION          = 2

DT_LEFT            = 0x00000000
DT_CENTER          = 0x00000001
DT_VCENTER         = 0x00000004
DT_SINGLELINE      = 0x00000020
DT_WORDBREAK       = 0x00000010

LWA_ALPHA          = 0x00000002

SW_SHOW            = 5

# ── Colours ───────────────────────────────────────────────
COL_BG       = 0x00201A1A   # Dark charcoal (visible dark bg)
COL_HEADER   = 0x00B41010   # Deep red header in BGR
COL_WHITE    = 0x00FFFFFF
COL_GREEN    = 0x0055C522   # #22C555 green
COL_ORANGE   = 0x000E59F5   # #F5590E orange
COL_RED      = 0x004444EF   # #EF4444 red
COL_GREY     = 0x00888888   # Lighter grey so labels are visible
COL_DIMGREY  = 0x00555555   # Visible divider
COL_CARD     = 0x00302828   # Card bg slightly lighter than bg

user32   = ctypes.windll.user32
gdi32    = ctypes.windll.gdi32
kernel32 = ctypes.windll.kernel32


class WNDCLASSEX(ctypes.Structure):
    _fields_ = [
        ("cbSize",        ctypes.c_uint),
        ("style",         ctypes.c_uint),
        ("lpfnWndProc",   ctypes.c_void_p),
        ("cbClsExtra",    ctypes.c_int),
        ("cbWndExtra",    ctypes.c_int),
        ("hInstance",     ctypes.c_void_p),
        ("hIcon",         ctypes.c_void_p),
        ("hCursor",       ctypes.c_void_p),
        ("hbrBackground", ctypes.c_void_p),
        ("lpszMenuName",  ctypes.c_wchar_p),
        ("lpszClassName", ctypes.c_wchar_p),
        ("hIconSm",       ctypes.c_void_p),
    ]


class PAINTSTRUCT(ctypes.Structure):
    _fields_ = [
        ("hdc",         ctypes.c_void_p),
        ("fErase",      ctypes.c_bool),
        ("rcPaint",     wintypes.RECT),
        ("fRestore",    ctypes.c_bool),
        ("fIncUpdate",  ctypes.c_bool),
        ("rgbReserved", ctypes.c_byte * 32),
    ]


class SecondBrainHUD:
    """
    Always-visible floating HUD — pure Win32, zero tkinter.
    Bottom-right corner, always on top, no taskbar entry.
    """

    WIDTH  = 260
    HEIGHT = 175

    def __init__(self, get_stats_fn, get_top_risks_fn):
        self.get_stats     = get_stats_fn
        self.get_top_risks = get_top_risks_fn
        self.hwnd          = None
        self.running       = False
        self._stats        = {}
        self._top          = []
        self._lock         = threading.Lock()
        self._proc         = None

    def start(self):
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self):
        try:
            self._create_window()
        except Exception as e:
            print(f"[HUD ERROR]: {e}")

    def _create_window(self):
        hinstance = kernel32.GetModuleHandleW(None)

        WNDPROC = ctypes.WINFUNCTYPE(
            ctypes.c_long,
            ctypes.c_void_p,
            ctypes.c_uint,
            ctypes.c_uint,
            ctypes.c_long
        )
        self._proc = WNDPROC(self._wnd_proc)

        wc            = WNDCLASSEX()
        wc.cbSize     = ctypes.sizeof(WNDCLASSEX)
        wc.style      = CS_HREDRAW | CS_VREDRAW
        wc.lpfnWndProc = ctypes.cast(self._proc, ctypes.c_void_p)
        wc.hInstance  = hinstance
        wc.lpszClassName = "SecondBrainHUD"
        wc.hbrBackground = gdi32.CreateSolidBrush(COL_BG)

        user32.RegisterClassExW(ctypes.byref(wc))

        sw = user32.GetSystemMetrics(0)  # screen width
        sh = user32.GetSystemMetrics(1)  # screen height
        x  = sw - self.WIDTH  - 12
        y  = sh - self.HEIGHT - 48

        self.hwnd = user32.CreateWindowExW(
            WS_EX_TOPMOST | WS_EX_TOOLWINDOW | WS_EX_LAYERED | WS_EX_NOACTIVATE,
            "SecondBrainHUD",
            "SecondBrain OS",
            WS_POPUP | WS_VISIBLE,
            x, y,
            self.WIDTH, self.HEIGHT,
            None, None, hinstance, None
        )

        # Set transparency (240/255 ≈ 94% opaque)
        user32.SetLayeredWindowAttributes(self.hwnd, 0, 240, LWA_ALPHA)

        # Fetch stats BEFORE showing so first paint has real data
        self._fetch_stats()

        user32.ShowWindow(self.hwnd, SW_SHOW)
        user32.UpdateWindow(self.hwnd)

        # Force to topmost position (belt-and-suspenders with WS_EX_TOPMOST)
        HWND_TOPMOST = -1
        SWP_NOMOVE   = 0x0002
        SWP_NOSIZE   = 0x0001
        user32.SetWindowPos(self.hwnd, HWND_TOPMOST, 0, 0, 0, 0,
                            SWP_NOMOVE | SWP_NOSIZE)

        # Refresh every 5 seconds
        user32.SetTimer(self.hwnd, 1, 5000, None)

        self.running = True
        print("[HUD]: Win32 HUD started")

        msg = wintypes.MSG()
        while user32.GetMessageW(ctypes.byref(msg), None, 0, 0) != 0:
            user32.TranslateMessage(ctypes.byref(msg))
            user32.DispatchMessageW(ctypes.byref(msg))

    def _wnd_proc(self, hwnd, msg, wparam, lparam):
        if msg == WM_PAINT:
            self._paint(hwnd)
            return 0
        elif msg == WM_TIMER:
            self._fetch_stats()
            user32.InvalidateRect(hwnd, None, True)
            return 0
        elif msg == WM_NCHITTEST:
            # Allow dragging the window
            return HTCAPTION
        elif msg == WM_DESTROY:
            user32.PostQuitMessage(0)
            return 0
        return user32.DefWindowProcW(hwnd, msg, wparam, lparam)

    def _fetch_stats(self):
        try:
            stats = self.get_stats()
            top   = self.get_top_risks(1)
            with self._lock:
                self._stats = stats
                self._top   = top
        except Exception as e:
            print(f"[HUD FETCH ERROR]: {e}")

    def _paint(self, hwnd):
        ps  = PAINTSTRUCT()
        hdc = user32.BeginPaint(hwnd, ctypes.byref(ps))

        with self._lock:
            stats = dict(self._stats)
            top   = list(self._top)

        w = self.WIDTH
        h = self.HEIGHT

        # ── Background ─────────────────────────────────────
        bg_brush = gdi32.CreateSolidBrush(COL_BG)
        rc_all   = wintypes.RECT(0, 0, w, h)
        user32.FillRect(hdc, ctypes.byref(rc_all), bg_brush)
        gdi32.DeleteObject(bg_brush)

        # ── Header bar ─────────────────────────────────────
        hdr_brush = gdi32.CreateSolidBrush(COL_HEADER)
        rc_hdr    = wintypes.RECT(0, 0, w, 28)
        user32.FillRect(hdc, ctypes.byref(rc_hdr), hdr_brush)
        gdi32.DeleteObject(hdr_brush)

        hdr_font = gdi32.CreateFontW(
            14, 0, 0, 0, 700, 0, 0, 0, 0, 0, 0, 0, 0, "Segoe UI"
        )
        old_font = gdi32.SelectObject(hdc, hdr_font)
        gdi32.SetTextColor(hdc, COL_WHITE)
        gdi32.SetBkMode(hdc, 1)  # transparent
        rc_title = wintypes.RECT(8, 6, w - 4, 26)
        user32.DrawTextW(hdc, "🧠  SecondBrain OS", -1,
                         ctypes.byref(rc_title),
                         DT_LEFT | DT_SINGLELINE)
        gdi32.SelectObject(hdc, old_font)
        gdi32.DeleteObject(hdr_font)

        # ── Active indicator ───────────────────────────────
        dot_font = gdi32.CreateFontW(
            11, 0, 0, 0, 700, 0, 0, 0, 0, 0, 0, 0, 0, "Segoe UI"
        )
        gdi32.SelectObject(hdc, dot_font)
        gdi32.SetTextColor(hdc, COL_GREEN)
        rc_dot = wintypes.RECT(w - 70, 8, w - 4, 24)
        user32.DrawTextW(hdc, "● ACTIVE", -1,
                         ctypes.byref(rc_dot),
                         DT_LEFT | DT_SINGLELINE)
        gdi32.DeleteObject(dot_font)

        # ── Stat cards (2x2 grid) ──────────────────────────
        apps     = stats.get("apps_monitored",  0)
        threats  = stats.get("threats_detected", 0)
        scanned  = stats.get("total_scanned",    0)
        alerts   = stats.get("alerts_fired",     0)

        card_data = [
            ("👁", str(apps),    "APPS",    COL_WHITE),
            ("🚨", str(threats), "THREATS", COL_RED    if threats > 0 else COL_WHITE),
            ("🔍", str(scanned), "SCANNED", COL_WHITE),
            ("⚠", str(alerts),  "ALERTS",  COL_ORANGE if alerts  > 0 else COL_WHITE),
        ]

        card_w = (w - 10) // 4
        for i, (icon, val, label, val_color) in enumerate(card_data):
            cx = 5 + i * card_w

            # Card bg
            card_brush = gdi32.CreateSolidBrush(COL_CARD)
            rc_card    = wintypes.RECT(cx, 32, cx + card_w - 2, 90)
            user32.FillRect(hdc, ctypes.byref(rc_card), card_brush)
            gdi32.DeleteObject(card_brush)

            # Icon
            icon_font = gdi32.CreateFontW(
                13, 0, 0, 0, 400, 0, 0, 0, 0, 0, 0, 0, 0, "Segoe UI Emoji"
            )
            gdi32.SelectObject(hdc, icon_font)
            gdi32.SetTextColor(hdc, COL_WHITE)
            rc_icon = wintypes.RECT(cx, 35, cx + card_w - 2, 52)
            user32.DrawTextW(hdc, icon, -1, ctypes.byref(rc_icon),
                             DT_CENTER | DT_SINGLELINE)
            gdi32.DeleteObject(icon_font)

            # Value
            val_font = gdi32.CreateFontW(
                13, 0, 0, 0, 700, 0, 0, 0, 0, 0, 0, 0, 0, "Segoe UI"
            )
            gdi32.SelectObject(hdc, val_font)
            gdi32.SetTextColor(hdc, val_color)
            rc_val = wintypes.RECT(cx, 52, cx + card_w - 2, 70)
            user32.DrawTextW(hdc, val, -1, ctypes.byref(rc_val),
                             DT_CENTER | DT_SINGLELINE)
            gdi32.DeleteObject(val_font)

            # Label
            lbl_font = gdi32.CreateFontW(
                9, 0, 0, 0, 400, 0, 0, 0, 0, 0, 0, 0, 0, "Segoe UI"
            )
            gdi32.SelectObject(hdc, lbl_font)
            gdi32.SetTextColor(hdc, COL_GREY)
            rc_lbl = wintypes.RECT(cx, 70, cx + card_w - 2, 88)
            user32.DrawTextW(hdc, label, -1, ctypes.byref(rc_lbl),
                             DT_CENTER | DT_SINGLELINE)
            gdi32.DeleteObject(lbl_font)

        # ── Divider ────────────────────────────────────────
        div_brush = gdi32.CreateSolidBrush(COL_DIMGREY)
        rc_div    = wintypes.RECT(0, 92, w, 93)
        user32.FillRect(hdc, ctypes.byref(rc_div), div_brush)
        gdi32.DeleteObject(div_brush)

        # ── Top risk label ─────────────────────────────────
        lbl_font2 = gdi32.CreateFontW(
            10, 0, 0, 0, 700, 0, 0, 0, 0, 0, 0, 0, 0, "Segoe UI"
        )
        gdi32.SelectObject(hdc, lbl_font2)
        gdi32.SetTextColor(hdc, COL_GREY)
        rc_risk_lbl = wintypes.RECT(8, 96, w - 8, 110)
        user32.DrawTextW(hdc, "TOP RISK", -1,
                         ctypes.byref(rc_risk_lbl),
                         DT_LEFT | DT_SINGLELINE)
        gdi32.DeleteObject(lbl_font2)

        # ── Top risk value ─────────────────────────────────
        risk_font = gdi32.CreateFontW(
            12, 0, 0, 0, 400, 0, 0, 0, 0, 0, 0, 0, 0, "Segoe UI"
        )
        gdi32.SelectObject(hdc, risk_font)

        if top:
            t      = top[0]
            score  = t.get("risk_score", 0)
            name   = t.get("name", "")[:22]
            text   = f"{name}  [{score}/100]"
            color  = COL_RED if score > 60 else COL_ORANGE if score > 30 else COL_GREY
        else:
            text  = "All apps clean  ✓"
            color = COL_GREEN

        gdi32.SetTextColor(hdc, color)
        rc_risk = wintypes.RECT(8, 108, w - 8, 128)
        user32.DrawTextW(hdc, text, -1, ctypes.byref(rc_risk),
                         DT_LEFT | DT_SINGLELINE)
        gdi32.DeleteObject(risk_font)

        # ── Timestamp ──────────────────────────────────────
        ts_font = gdi32.CreateFontW(
            9, 0, 0, 0, 400, 0, 0, 0, 0, 0, 0, 0, 0, "Consolas"
        )
        gdi32.SelectObject(hdc, ts_font)
        gdi32.SetTextColor(hdc, COL_DIMGREY)
        ts_text = datetime.now().strftime("Updated %H:%M:%S")
        rc_ts   = wintypes.RECT(8, 144, w - 8, 158)
        user32.DrawTextW(hdc, ts_text, -1, ctypes.byref(rc_ts),
                         DT_LEFT | DT_SINGLELINE)
        gdi32.DeleteObject(ts_font)

        user32.EndPaint(hwnd, ctypes.byref(ps))

    def stop(self):
        self.running = False
        if self.hwnd:
            try:
                user32.PostMessageW(self.hwnd, WM_DESTROY, 0, 0)
            except Exception:
                pass