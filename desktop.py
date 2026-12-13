"""
مركز الشبكة — نسخة سطح المكتب لويندوز
  NetCenter.exe            ← يفتح نافذة البرنامج (ويشغّل الخادم إن لم يكن يعمل)
  NetCenter.exe --service  ← الخادم فقط في الخلفية (تشغّله مهمة مجدولة عند الدخول)
  NetCenter.exe --sql-backup DB "FOLDER"  ← نسخة احتياطية (تستدعيها مهمة النسخ اليومي)
"""
from __future__ import annotations

import json
import os
import sys
import threading
import time
import urllib.request

os.environ.setdefault("NETCENTER_NO_BROWSER", "1")


def _port() -> int:
    try:
        from netcenter import CFG
        return int(os.environ.get("NETCENTER_PORT") or CFG.get("port") or 8080)
    except Exception:
        return 8080


def alive(port: int) -> bool:
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/state", timeout=1.5) as r:
            return "pin" in json.loads(r.read().decode("utf-8", "ignore")) or r.status == 200
    except Exception:
        return False


def run_server():
    import netcenter
    netcenter.main()


def window(port: int):
    url = f"http://localhost:{port}/"
    try:
        import webview  # pywebview → WebView2 (مدمج في ويندوز 10/11)
    except Exception:
        webview = None
    if webview is None:
        import webbrowser
        webbrowser.open(url)
        return False
    ico = os.path.join(getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__))), "web", "netcenter.ico")
    webview.create_window("مركز الشبكة — NetCenter", url, width=1280, height=860, min_size=(420, 640), text_select=True,
                          background_color="#0d1110")
    webview.start(private_mode=False, storage_path=os.path.join(os.environ.get("LOCALAPPDATA", os.path.expanduser("~")), "NetCenter", "webview"),
                  icon=ico if os.path.exists(ico) else None)
    return True


def main():
    args = sys.argv[1:]
    if len(args) >= 3 and args[0] == "--sql-backup":
        import netcenter
        print(netcenter.SRV.sql_backup_now(args[1], args[2]))
        return
    if "--service" in args:
        run_server()
        return
    port = _port()
    owns = False
    for _ in range(10):  # قد يكون الخادم الخلفي يبدأ للتو
        if alive(port):
            break
        time.sleep(0.3)
    if not alive(port):
        threading.Thread(target=run_server, daemon=True).start()
        owns = True
        for _ in range(60):
            if alive(port):
                break
            time.sleep(0.25)
    shown = window(port)
    if owns and not shown:
        # بدون نافذة: يبقى الخادم يعمل حتى إغلاق العملية
        while True:
            time.sleep(3600)


if __name__ == "__main__":
    main()
