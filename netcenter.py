"""
مركز الشبكة — NetCenter
خادم صغير يعمل على كمبيوتر متصل بشبكة الراوتر، ويقدّم واجهة تحكم لكل أجهزة الشبكة
(آيفون، أندرويد، ويندوز، ماك) على:  http://<عنوان-الكمبيوتر>:8080
"""
from __future__ import annotations

import base64
import csv
import hashlib
import hmac
import io
import json
import os
import platform
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
import random
import re
import socket
import webbrowser
from datetime import datetime
from functools import wraps
from pathlib import Path

from flask import Flask, Response, abort, jsonify, request, send_file, send_from_directory, session

import router as R
import server_tools as SV
from agent import build_join_bat

APP_DIR = Path(__file__).resolve().parent
if getattr(sys, "frozen", False):  # نسخة ويندوز المثبّتة (PyInstaller)
    APP_DIR = Path(getattr(sys, "_MEIPASS", Path(sys.executable).parent))
    DATA = Path(os.environ.get("PROGRAMDATA") or Path.home()) / "NetCenter"
else:
    DATA = APP_DIR / "data"
DATA = Path(os.environ.get("NETCENTER_DATA") or DATA)
WEB = APP_DIR / "web"
DATA.mkdir(parents=True, exist_ok=True)
CFG_FILE = DATA / "config.json"
DEV_FILE = DATA / "devices.json"
SCHED_FILE = DATA / "schedules.json"
VERSION = "7.4.4"
IS_WIN = platform.system() == "Windows"
RUN = {"port": None}

# ============================================================ config & secrets
def load_json(p: Path, default):
    try:
        return json.loads(p.read_text("utf-8"))
    except Exception:
        return default


def save_json(p: Path, obj):
    tmp = p.with_suffix(".tmp")
    tmp.write_text(json.dumps(obj, ensure_ascii=False, indent=2), "utf-8")
    tmp.replace(p)


CFG = load_json(CFG_FILE, {})
CFG.setdefault("secret", secrets.token_hex(32))
CFG.setdefault("port", 8080)
CFG.setdefault("share_dir", str(APP_DIR / "Shared"))
CFG.setdefault("share_pin", "")
CFG.setdefault("share_upload", True)
CFG.setdefault("watchdog", True)
# تهيئة مسبقة عبر متغيرات البيئة (للتشغيل في Google Colab أو بدون واجهة إعداد)
if os.environ.get("NETCENTER_ROUTER") and not CFG.get("router_url"):
    CFG["router_url"] = os.environ["NETCENTER_ROUTER"]
    CFG["router_user"] = os.environ.get("NETCENTER_ROUTER_USER", "admin")
save_json(CFG_FILE, CFG)
DEVMETA = load_json(DEV_FILE, {})
CFG.setdefault("enforce", True)
CFG.setdefault("alerts", {"enabled": True, "min_sinr": 5, "min_mbps": 25, "check_min": 30, "no5g": True})
CFG.setdefault("wg", {"name": "SCHOOL", "token": secrets.token_urlsafe(12), "user": "netshare", "drives": [], "printers": [], "default_printer": "",
                      "static": False})
CFG.setdefault("ipplan", {"servers": 2, "printers": 10, "pcs": 40, "start": ""})
AGENTS_FILE = DATA / "agents.json"
AGENTS = load_json(AGENTS_FILE, {})
CHECKS: dict = {}

# ---------- router profiles (one per router / network)
PROFILE_KEYS = ["router_url", "router_user", "router_family", "router_label", "router_pass_store", "router_pass_obf", "locked", "orig_mask"]
CFG.setdefault("routers", [])
if CFG.get("router_url") and not CFG["routers"]:
    pid = "r" + secrets.token_hex(3)
    CFG["routers"].append({"id": pid, **{k: CFG.get(k) for k in PROFILE_KEYS if k in CFG}})
    CFG["active_router"] = pid


def url_host(u: str) -> str:
    import re as _re
    return _re.sub(r"^https?://", "", u or "").strip("/").split("/")[0].split(":")[0]


def profile(pid=None) -> dict | None:
    pid = pid or CFG.get("active_router")
    return next((r for r in CFG["routers"] if r["id"] == pid), None)


def save_active_profile():
    p = profile()
    if p:
        for k in PROFILE_KEYS:
            if k in CFG:
                p[k] = CFG[k]
            else:
                p.pop(k, None)
    save_json(CFG_FILE, CFG)


def load_profile(pid):
    save_active_profile()
    p = profile(pid)
    for k in PROFILE_KEYS:
        CFG.pop(k, None)
        if p and p.get(k) is not None:
            CFG[k] = p[k]
    CFG["active_router"] = pid
    save_json(CFG_FILE, CFG)

KEYRING_SERVICE = "NetCenter-router"


def store_router_password(user: str, pw: str):
    """يحفظ كلمة مرور الراوتر في مدير بيانات اعتماد ويندوز إن أمكن، وإلا في ملف الإعداد مخفية."""
    try:
        import keyring
        keyring.set_password(KEYRING_SERVICE, CFG.get("active_router") or user or "admin", pw)
        CFG["router_pass_store"] = "keyring"
        CFG.pop("router_pass_obf", None)
    except Exception:
        key = hashlib.sha256(CFG["secret"].encode()).digest()
        data = bytes(b ^ key[i % len(key)] for i, b in enumerate(pw.encode()))
        CFG["router_pass_obf"] = base64.b64encode(data).decode()
        CFG["router_pass_store"] = "file"
    save_json(CFG_FILE, CFG)


def read_router_password() -> str:
    if CFG.get("router_pass_store") == "keyring":
        try:
            import keyring
            return keyring.get_password(KEYRING_SERVICE, CFG.get("active_router") or CFG.get("router_user") or "admin") or ""
        except Exception:
            return ""
    obf = CFG.get("router_pass_obf")
    if obf:
        key = hashlib.sha256(CFG["secret"].encode()).digest()
        data = base64.b64decode(obf)
        return bytes(b ^ key[i % len(key)] for i, b in enumerate(data)).decode()
    return ""


def hash_pin(pin: str, salt: str | None = None) -> str:
    salt = salt or secrets.token_hex(8)
    h = hashlib.pbkdf2_hmac("sha256", pin.encode(), salt.encode(), 120_000).hex()
    return f"{salt}${h}"


if os.environ.get("NETCENTER_PIN") and not CFG.get("pin"):
    CFG["pin"] = hash_pin(os.environ["NETCENTER_PIN"])
    CFG["pin_len"] = len(os.environ["NETCENTER_PIN"])
    save_json(CFG_FILE, CFG)
if os.environ.get("NETCENTER_ROUTER_PASS") and CFG.get("router_url") and not CFG.get("router_pass_store"):
    store_router_password(CFG.get("router_user") or "admin", os.environ["NETCENTER_ROUTER_PASS"])


def check_pin(pin: str, stored: str) -> bool:
    try:
        salt, _ = stored.split("$", 1)
        return hmac.compare_digest(hash_pin(pin, salt), stored)
    except Exception:
        return False


# ============================================================ router state
class State:
    router = None
    info: dict = {}
    allowed: list = []
    default_mask = ""
    last: dict = {}
    hist: list = []
    error = ""
    scan = {"running": False, "abort": False, "progress": 0, "status": "", "results": [], "bands": []}
    bad_since = None
    gateway = None
    new_router = None
    last_enforce = 0
    alerts: dict = {}
    update: dict = {}
    alert_log: list = load_json(DATA / "alerts.json", [])
    cond_since: dict = {}
    seen5g = 0
    last_check = 0
    check = {"t": None, "mbps": None}
    devcache: list = []
    devcache_t = 0
    lanscan: dict = {}
    lanscan_t = 0
    last_init = 0
    next_router_try = 0.0
    router_fails = 0
    auth_dead = False
    events: list = load_json(DATA / "events.json", [])
    health: dict = {}
    seen_active: dict = {}
    lock = threading.RLock()


S = State()
SRV = SV.make_server(demo=(os.environ.get("NETCENTER_ROUTER") == "demo"))


def log(msg: str):
    S.events.insert(0, {"t": time.time(), "m": msg})
    del S.events[300:]
    save_json(DATA / "events.json", S.events)


def router_ready() -> bool:
    return S.router is not None


def init_router() -> tuple[bool, str]:
    if not CFG.get("router_url"):
        return False, "not configured"
    S.last_init = time.time()
    cfg = dict(CFG)
    cfg["router_pass"] = read_router_password()
    try:
        r = R.make_router(cfg)
        r.connect()
        S.info = r.info()
        S.allowed, S.default_mask = r.allowed_bands()
        S.router = r
        S.error = ""
        S.router_fails = 0
        S.next_router_try = 0.0
        S.auth_dead = False
        if not CFG.get("orig_mask"):
            CFG["orig_mask"] = r.status().get("lteMask") or S.default_mask
            save_json(CFG_FILE, CFG)
        return True, ""
    except Exception as e:
        S.router = None
        S.router_fails += 1
        raw = f"{type(e).__name__}: {e}"
        if "108006" in raw or "108007" in raw:
            # الراوتر رفض البيانات نفسها: كل محاولة إضافية ترفع عدّاد القفل لديه
            # وتمنع الدخول حتى من المتصفح. توقف تام حتى يحدّث المستخدم كلمة المرور.
            S.auth_dead = True
            S.next_router_try = float("inf")
            S.error = friendly_err(e) + " — أوقفنا المحاولات التلقائية حتى لا يقفل الراوتر حسابك. أدخل كلمة المرور الصحيحة بإعادة ربط الراوتر، أو جرّب زر «فحص الدخول»."
        else:
            S.error = friendly_err(e)
            # تراجع تصاعدي: لا نزعج الراوتر بمحاولات متتالية (كلمة مرور خاطئة تقفل الراوتر)
            S.next_router_try = time.time() + min(600, 30 * (2 ** min(S.router_fails - 1, 4)))
        return False, S.error


def friendly_err(e: Exception) -> str:
    s = f"{type(e).__name__}: {e}"
    if "auth-backoff" in s:
        return "توقفت محاولات الدخول للراوتر مؤقتاً بعد تكرار الفشل — تأكد من كلمة مرور الراوتر وانتظر عشر دقائق"
    if "100002" in s or "NotSupported" in s:
        return "الراوتر رفض الطلب — غالباً أوقف الدخول مؤقتاً بعد محاولات كلمة مرور خاطئة، انتظر حتى ينتهي القفل (نحو 30 دقيقة) ثم أدخل كلمة المرور الصحيحة"
    if "unsupported" in s:
        return "هذه الخاصية غير مدعومة في هذا الراوتر (متاحة لراوترات هواوي)"
    if "Username" in s or "Password" in s or "108006" in s or "108007" in s:
        return "اسم المستخدم أو كلمة مرور الراوتر غير صحيحة"
    if "108003" in s:
        return "الراوتر يسمح بمستخدم واحد في نفس الوقت — سجّل الخروج من صفحة الراوتر في المتصفح ثم أعد المحاولة"
    if "108002" in s or "108009" in s:
        return "الراوتر أوقف تسجيل الدخول مؤقتاً بعد محاولات خاطئة — انتظر دقائق"
    if "Connection" in s or "timed out" in s or "Max retries" in s:
        return "لا يوجد اتصال بالراوتر — تأكد أن هذا الكمبيوتر متصل بشبكة الراوتر وأن العنوان صحيح"
    return s[:200]


def orig_mask() -> str:
    return CFG.get("orig_mask") or S.default_mask


# ---------- background: poll + history + watchdog
def network_watch():
    """يراقب الشبكة الحالية: إذا تغيّر الراوتر يختار ملفه المحفوظ تلقائياً أو ينبّه لراوتر جديد."""
    if CFG.get("router_url") == "demo":
        return
    gw = R.default_gateway()
    if not gw or gw == S.gateway:
        return
    S.gateway = gw
    match = next((r for r in CFG["routers"] if url_host(r.get("router_url")) == gw), None)
    if match and match["id"] != CFG.get("active_router"):
        load_profile(match["id"])
        if S.router:
            S.router.close()
        S.router = None
        log(f"تم التعرّف على الشبكة — التبديل إلى {match.get('router_label') or gw}")
        S.new_router = None
    elif not match:
        S.new_router = R.identify(gw)


def enforce_lock(st):
    """تثبيت دائم: بعد إعادة تشغيل الراوتر أو أي تغيير، يعيد الترددات المقفلة."""
    locked = CFG.get("locked")
    if not (CFG.get("enforce") and locked and getattr(S.router, "caps", {}).get("bands") and st.get("connected") is not None):
        return
    want = R.mask_from_bands(locked).upper()
    if (st.get("lteMask") or "").upper() != want and time.time() - S.last_enforce > 60:
        S.last_enforce = time.time()
        S.router.set_lte_mask(want)
        log("إعادة تثبيت الترددات " + " + ".join(f"B{b}" for b in locked) + " (تغيّرت — غالباً بعد إعادة تشغيل الراوتر)")


def raise_alert(key, level, msg, **extra):
    if key in S.alerts:
        S.alerts[key].update(extra)  # حدّث بيانات زر الإصلاح دون تكرار التنبيه
        return
    S.alerts[key] = {"key": key, "level": level, "msg": msg, "t": time.time(), **extra}
    S.alert_log.insert(0, {"t": time.time(), "m": msg, "level": level})
    del S.alert_log[200:]
    save_json(DATA / "alerts.json", S.alert_log)
    log("تنبيه: " + msg)
    if level in ("r", "a", "g"):
        threading.Thread(target=tg_send, args=("مركز الشبكة — تنبيه جديد:\n" + msg,), daemon=True).start()


def clear_alert(key):
    a = S.alerts.pop(key, None)
    if a:
        S.alert_log.insert(0, {"t": time.time(), "m": "زال: " + a["msg"], "level": "ok"})
        save_json(DATA / "alerts.json", S.alert_log)


# ============================================================ 7.3: إشعارات تيليجرام
def _obf(s: str) -> str:
    key = hashlib.sha256(CFG["secret"].encode()).digest()
    return base64.b64encode(bytes(b ^ key[i % len(key)] for i, b in enumerate(s.encode()))).decode()


def _deobf(s: str) -> str:
    try:
        key = hashlib.sha256(CFG["secret"].encode()).digest()
        data = base64.b64decode(s)
        return bytes(b ^ key[i % len(key)] for i, b in enumerate(data)).decode()
    except Exception:
        return ""


def tg_cfg() -> dict:
    return CFG.get("telegram") or {}


def tg_send(text: str):
    tg = tg_cfg()
    token = _deobf(tg.get("token_obf", ""))
    if not (tg.get("on") and token and tg.get("chat")):
        return False, "off"
    try:
        payload = json.dumps({"chat_id": tg["chat"], "text": text}).encode()
        req = urllib.request.Request("https://api.telegram.org/bot" + token + "/sendMessage",
                                     data=payload, headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(req, timeout=10) as r:
            return (r.status == 200), "HTTP " + str(r.status)
    except Exception as e:
        return False, f"{type(e).__name__}: {e}"


# ============================================================ 7.3: التقرير اليومي
REPORTS_FILE = DATA / "reports.json"
REPORTS = load_json(REPORTS_FILE, [])


def build_daily_report(day_start: float | None = None) -> dict:
    now = time.time()
    if day_start is None:
        lt = time.localtime(now)
        day_start = time.mktime((lt.tm_year, lt.tm_mon, lt.tm_mday, 0, 0, 0, 0, 0, -1))
    day_end = day_start + 86400
    ev = [e for e in S.events if day_start <= e.get("t", 0) < day_end]
    al = [a for a in S.alert_log if day_start <= a.get("t", 0) < day_end]
    alerts_n = sum(1 for a in al if a.get("level") in ("r", "a"))
    resolved = sum(1 for a in al if a.get("level") == "ok")
    repairs = sum(1 for e in ev if "إصلاح" in e.get("m", ""))
    blocks = sum(1 for e in ev if "حظر" in e.get("m", ""))
    vpn_c = sum(1 for e in ev if "VPN" in e.get("m", "") and "اتصال" in e.get("m", ""))
    online = len(S.devcache or [])
    date_s = time.strftime("%Y-%m-%d", time.localtime(day_start))
    lines = [
        f"الأجهزة على الشبكة الآن: {online}",
        f"تنبيهات اليوم: {alerts_n}" + (f" (زال منها {resolved})" if resolved else ""),
        f"عمليات إصلاح الشبكة: {repairs}",
        f"عمليات الحظر: {blocks}",
    ]
    used = sum((USAGE.get(date_s) or {}).values())
    if used:
        lines.append(f"استهلاك الإنترنت: {used / 1e9:.1f} جيجابايت" if used >= 1e9 else f"استهلاك الإنترنت: {used / 1e6:.0f} ميجابايت")
    if vpn_c:
        lines.append(f"اتصالات VPN: {vpn_c}")
    if not alerts_n:
        lines.append("يوم هادئ، لا أعطال مسجلة.")
    return {"date": date_s, "generated": now, "lines": lines,
            "stats": {"devices": online, "alerts": alerts_n, "resolved": resolved,
                      "repairs": repairs, "blocks": blocks, "vpn": vpn_c}}


def report_text(rep: dict) -> str:
    return "مركز الشبكة — التقرير اليومي " + rep["date"] + "\n" + "\n".join("• " + l for l in rep["lines"])


def dailypoller():
    time.sleep(60)
    last = ""
    while True:
        now = time.localtime()
        today = time.strftime("%Y-%m-%d", now)
        if now.tm_hour == 23 and now.tm_min >= 55 and last != today:
            last = today
            try:
                rep = build_daily_report()
                REPORTS.insert(0, rep)
                del REPORTS[30:]
                save_json(REPORTS_FILE, REPORTS)
                log("أُنشئ التقرير اليومي")
                tg_send(report_text(rep))
            except Exception as e:
                log("تعذر إنشاء التقرير اليومي: " + f"{type(e).__name__}")
        time.sleep(30)


# ============================================================ 7.3: سجل استهلاك الإنترنت
USAGE_FILE = DATA / "usage.json"
USAGE = load_json(USAGE_FILE, {})


def _usage_add(key: str, nbytes: float):
    if nbytes <= 0:
        return
    day = time.strftime("%Y-%m-%d")
    d = USAGE.setdefault(day, {})
    d[key] = d.get(key, 0) + nbytes
    while len(USAGE) > 31:
        USAGE.pop(sorted(USAGE)[0], None)


def usagepoller():
    """كل دقيقة: MikroTik/Demo = عدادات لكل جهاز، Huawei = معدل السرعة الكلي (لا تتوفر أرقام لكل جهاز فيه)."""
    time.sleep(45)
    prev = {}
    save_t = 0
    while True:
        try:
            if S.router is not None:
                if hasattr(S.router, "usage_snapshot"):
                    snap = S.router.usage_snapshot() or {}
                    ip2mac = {d.get("ip"): d.get("mac") for d in (S.devcache or []) if d.get("ip") and d.get("mac")}
                    for ip, cur in snap.items():
                        last = prev.get(ip)
                        prev[ip] = cur
                        if last is None:
                            continue
                        delta = cur - last if cur >= last else cur
                        mac = ip2mac.get(ip)
                        if mac and delta > 0:
                            _usage_add(mac, delta)
                else:
                    st = S.router.status() or {}
                    mb = (float(st.get("dl") or 0) + float(st.get("ul") or 0)) / 8.0
                    if mb > 0:
                        _usage_add("_total", mb * 60 * 1e6)
        except Exception:
            pass
        if time.time() - save_t > 300:
            save_t = time.time()
            save_json(USAGE_FILE, USAGE)
        time.sleep(60)


# ============================================================ 7.3: التحديث التلقائي
def _ver_tuple(s: str):
    m = re.findall(r"\d+", s or "")
    m = (m + ["0", "0", "0"])[:3]
    return tuple(int(x) for x in m)


def check_update(force: bool = False) -> dict:
    u = S.update
    if not force and time.time() - u.get("checked", 0) < 6 * 3600:
        return u
    u["checked"] = time.time()
    try:
        req = urllib.request.Request("https://api.github.com/repos/abodaood/netcenter/releases/tags/latest",
                                     headers={"User-Agent": "NetCenter/" + VERSION, "Accept": "application/vnd.github+json"})
        with urllib.request.urlopen(req, timeout=15) as r:
            data = json.loads(r.read().decode())
        latest, asset = "", ""
        for a in data.get("assets", []):
            m = re.match(r"NetCenter-Setup-(\d+\.\d+\.\d+)\.exe$", a.get("name", ""))
            if m and (not latest or _ver_tuple(m.group(1)) > _ver_tuple(latest)):
                latest, asset = m.group(1), a.get("browser_download_url", "")
        u["latest"] = latest or None
        u["asset"] = asset
        u["page"] = data.get("html_url", "")
        u["notes"] = (data.get("body") or "")[:2000]
        u["error"] = ""
        if latest and _ver_tuple(latest) > _ver_tuple(VERSION) and u.get("announced") != latest:
            u["announced"] = latest
            log(f"يتوفر إصدار جديد {latest} (الحالي {VERSION})")
            tg_send(f"مركز الشبكة: يتوفر إصدار جديد {latest} — حدّث من صفحة الإعدادات")
    except Exception as e:
        u["error"] = f"{type(e).__name__}: {e}"
    return u


# ============================================================ device usage schedules (بديل نت كافيه)
ROS_DAYS = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"]  # الفهرس = weekday() في بايثون
SCHED = load_json(SCHED_FILE, {})
SCHED.setdefault("schedules", [])          # [{id,name,macs,start,end,days(0=اثنين),enabled,except_until}]
SCHED.setdefault("sched_blocked", {})      # أجهزة حظرها الجدول (منفصلة تماماً عن اليدوي — لا يفك الجدول حظراً يدوياً أبداً)
SCHED.setdefault("manual_blocked", {})     # أجهزة حظرها المستخدم يدوياً
SCHED.setdefault("exam", {"on": False, "exempt": [], "blocked": {}})  # 7.3: وضع الاختبارات — طبقة ثالثة مستقلة


def sched_save():
    save_json(SCHED_FILE, SCHED)


def sched_window_open(sc, now=None) -> bool:
    """True = الوقت الحالي داخل نافذة السماح (أو الجدول موقّف/مستثنى) فيسمح الجهاز."""
    now = now or time.localtime()
    if not sc.get("enabled", True):
        return True
    if float(sc.get("except_until") or 0) > time.time():
        return True
    days = sc.get("days") or []
    t0, t1 = sc.get("start") or "00:00", sc.get("end") or "23:59"
    cur = time.strftime("%H:%M", now)
    wd = now.tm_wday
    on = lambda d: not days or d in days
    if t0 <= t1:
        return on(wd) and t0 <= cur < t1
    return (on(wd) and cur >= t0) or (on((wd + 6) % 7) and cur < t1)  # نافذة تعبر منتصف الليل


def sched_blocked_macs() -> set:
    out = set()
    for sc in SCHED["schedules"]:
        if not sched_window_open(sc):
            out.update(sc.get("macs") or [])
    return out


def sched_apply():
    """يطبّق الجداول. MikroTik: قواعد في الراوتر نفسه (تعمل والبرنامج مغلق). Huawei/Demo: set_block كل 30 ثانية."""
    if S.router is None or not getattr(S.router, "caps", {}).get("schedule"):
        return
    fam = getattr(S.router, "family", "")
    if fam == "mikrotik":
        changed = False
        for sc in SCHED["schedules"]:
            want = bool(sc.get("enabled", True)) and float(sc.get("except_until") or 0) <= time.time()
            if want != bool(sc.get("_applied")):
                try:
                    if want:
                        S.router.set_schedule(sc.get("macs") or [], sc.get("start") or "00:00", sc.get("end") or "23:59",
                                              [ROS_DAYS[d] for d in (sc.get("days") or []) if isinstance(d, int) and 0 <= d <= 6], sc["id"])
                    else:
                        S.router.remove_schedule(sc["id"])
                    sc["_applied"] = want
                    changed = True
                except Exception as e:
                    log("تعذّر تطبيق الجدول في الراوتر: " + str(e)[:120])
        if changed:
            sched_save()
        return
    # huawei / demo
    want = sched_blocked_macs()
    sb, manual = SCHED["sched_blocked"], SCHED["manual_blocked"]
    for mac in sorted(want - set(sb)):
        try:
            S.router.set_block(mac, "جدول استخدام", True)
            sb[mac] = time.time()
        except RuntimeError as e:
            if "full" in str(e):
                raise_alert("sched_full", "r", "قائمة حظر الراوتر ممتلئة (16 جهازاً كحد أقصى في هواوي) — حرّر أجهزة أو استخدم MikroTik للجداول")
        except Exception:
            pass
    for mac in sorted(set(sb) - want):
        if mac not in manual:
            try:
                S.router.set_block(mac, "", False)
            except Exception:
                pass
        sb.pop(mac, None)
    sched_save()
    # تنبيه عند الاقتراب من حد هواوي (16)
    if fam == "huawei":
        try:
            n = sum(1 for d in (S.devcache or []) if d.get("blocked")) or len(getattr(S.router, "blocked", {}))
            if n >= 14:
                raise_alert("sched_full", "a", f"اقتربت من حد الحظر في راوتر هواوي ({n}/16) — الجداول الجديدة قد تفشل")
            else:
                clear_alert("sched_full")
        except Exception:
            pass


def exam_apply():
    """7.3: وضع الاختبارات — حظر فوري لكل الأجهزة ما عدا المستثناة، دون المساس بالحظر اليدوي أو المجدول."""
    ex = SCHED["exam"]
    if S.router is None or not getattr(S.router, "caps", {}).get("block"):
        return
    manual = SCHED["manual_blocked"]
    sched_b = sched_blocked_macs()
    changed = False
    if ex.get("on"):
        want = {d.get("mac") for d in (S.devcache or []) if d.get("mac") and d.get("mac") != "SELF"}
        want -= set(ex.get("exempt") or []) | set(manual) | sched_b
        for mac in sorted(want - set(ex["blocked"])):
            try:
                S.router.set_block(mac, "وضع الاختبارات", True)
                ex["blocked"][mac] = time.time()
                changed = True
            except RuntimeError as e:
                if "full" in str(e):
                    raise_alert("exam_full", "r", "قائمة حظر الراوتر ممتلئة — وضع الاختبارات لا يحظر المزيد (حد هواوي 16 جهازاً)")
                    break
            except Exception:
                pass
        for mac in sorted(set(ex["blocked"]) - want - sched_b):
            if mac not in manual:
                try:
                    S.router.set_block(mac, "", False)
                except Exception:
                    pass
            ex["blocked"].pop(mac, None)
            changed = True
    else:
        for mac in sorted(set(ex["blocked"])):
            if mac not in manual and mac not in sched_b:
                try:
                    S.router.set_block(mac, "", False)
                except Exception:
                    pass
            ex["blocked"].pop(mac, None)
            changed = True
    if changed:
        sched_save()


def schedpoller():
    while True:
        try:
            sched_apply()
            exam_apply()
        except Exception:
            pass
        time.sleep(30)


def held(key, cond, secs):
    """True إذا استمر الشرط مدة secs."""
    if not cond:
        S.cond_since.pop(key, None)
        return False
    S.cond_since.setdefault(key, time.time())
    return time.time() - S.cond_since[key] >= secs


def check_alerts(st):
    A = CFG.get("alerts") or {}
    if not A.get("enabled"):
        S.alerts.clear()
        return
    caps = getattr(S.router, "caps", {})
    if held("off", not st.get("connected"), 60):
        raise_alert("off", "r", "انقطع الإنترنت عن الراوتر")
    elif st.get("connected"):
        clear_alert("off")
    if caps.get("signal") and st.get("connected"):
        if st.get("has5g"):
            S.seen5g = time.time()
        lost = A.get("no5g") and not st.get("has5g") and time.time() - S.seen5g < 6 * 3600
        if held("no5g", lost, 120):
            raise_alert("no5g", "a", "فقد الراوتر شبكة 5G ويعمل على 4G فقط — السرعة أقل")
        elif not lost:
            clear_alert("no5g")
        q = st.get("nrSinr") if st.get("has5g") else st.get("sinr")
        weak = q is not None and q < float(A.get("min_sinr", 5))
        if held("weak", weak, 120):
            raise_alert("weak", "a", f"الإشارة ضعيفة (نقاء {q} dB) — جرّب فحص الترددات أو نقل الراوتر قرب النافذة")
        elif not weak:
            clear_alert("weak")
    mins = float(A.get("check_min") or 0)
    if mins > 0 and st.get("connected") and time.time() - S.last_check > mins * 60 and not S.scan["running"]:
        S.last_check = time.time()
        threading.Thread(target=light_speed_check, daemon=True).start()


def light_speed_check():
    """قياس خفيف للسرعة (حوالي 10 ميجابايت) لاكتشاف البطء."""
    mbps = None
    try:
        if hasattr(S.router, "speed_sample"):
            mbps = S.router.speed_sample()
        else:
            mbps, _err = measure_speed(8.0)
    except Exception:
        mbps = None
    S.check = {"t": time.time(), "mbps": mbps}
    lim = float((CFG.get("alerts") or {}).get("min_mbps", 25))
    if mbps is not None and mbps < lim:
        raise_alert("slow", "a", f"السرعة منخفضة: {mbps} ميجابت/ث (الحد الأدنى المطلوب {lim:g})")
    elif mbps is not None:
        clear_alert("slow")


def poller():
    last_csv = 0
    last_net = 0
    while True:
        try:
            if time.time() - last_net > 30:
                last_net = time.time()
                network_watch()
            if time.time() - S.update.get("checked", 0) > 6 * 3600:
                threading.Thread(target=check_update, daemon=True).start()
            if S.router is None and CFG.get("router_url") and not S.auth_dead and time.time() >= S.next_router_try:
                init_router()
            if S.router is not None and not S.scan["running"]:
                st = S.router.status()
                S.last = st
                S.hist.append({k: st.get(k) for k in ("t", "dl", "ul", "sinr", "nrSinr", "rsrp", "nrRsrp", "connected", "has5g", "lteBand")})
                cutoff = time.time() - 6 * 3600
                while S.hist and S.hist[0]["t"] < cutoff:
                    S.hist.pop(0)
                watchdog(st)
                enforce_lock(st)
                check_alerts(st)
                if time.time() - last_csv > 30:
                    last_csv = time.time()
                    append_csv(st)
                S.error = ""
        except Exception as e:
            S.error = friendly_err(e)
        time.sleep(3)


def append_csv(st: dict):
    f = DATA / f"log-{datetime.now():%Y-%m}.csv"
    new = not f.exists()
    with f.open("a", newline="", encoding="utf-8-sig") as fh:
        w = csv.writer(fh)
        if new:
            w.writerow(["time", "network", "lte_band", "rsrp", "rsrq", "sinr", "nr_band", "nr_rsrp", "nr_sinr", "dl_mbps", "ul_mbps", "locked_bands"])
        w.writerow([datetime.now().strftime("%Y-%m-%d %H:%M:%S"), ("5G" if st.get("has5g") else "4G") if st.get("connected") else "off",
                    st.get("lteBand"), st.get("rsrp"), st.get("rsrq"), st.get("sinr"), st.get("nr"), st.get("nrRsrp"), st.get("nrSinr"),
                    round(st.get("dl") or 0, 2), round(st.get("ul") or 0, 2), "+".join(map(str, R.bands_from_mask(st.get("lteMask") or "")))])


def is_locked(st=None) -> bool:
    st = st or S.last
    return bool(CFG.get("locked")) and (st.get("lteMask") or "").upper() != orig_mask().upper()


def watchdog(st):
    if not CFG.get("watchdog") or not is_locked(st):
        S.bad_since = None
        return
    bad = (not st.get("connected")) or (not st.get("has5g") and st.get("sinr") is not None and st["sinr"] < 0)
    if not bad:
        S.bad_since = None
        return
    S.bad_since = S.bad_since or time.time()
    if time.time() - S.bad_since > 60:
        S.bad_since = None
        restore_auto("الحماية التلقائية: ضعف الاتصال")


def restore_auto(why=""):
    S.router.set_lte_mask(orig_mask())
    CFG.pop("locked", None)
    save_active_profile()
    log("رجوع للوضع التلقائي" + (f" — {why}" if why else ""))


# ---------- band scan (runs on the server; the page may close)
COMMON_SA = [1, 3, 7, 8, 20, 28, 38, 40, 41, 42]

def run_scan(bands: list[int], fast: float = 1.0, auto_lock: bool = False, top_n: int = 3):
    sc = S.scan
    sc.update(running=True, abort=False, progress=0, status="بدء الفحص…", results=[], bands=bands)
    start_mask = None
    try:
        try:
            start_mask = S.router.status().get("lteMask") or orig_mask()
        except Exception:
            start_mask = orig_mask()
        log("بدء فحص الترددات: " + ", ".join(f"B{b}" for b in bands))
        for i, b in enumerate(bands):
            if sc["abort"]:
                break
            sc["progress"] = round(i / len(bands) * 100)
            sc["status"] = f"B{b}: يبدّل التردد…"
            try:
                S.router.set_lte_mask(R.mask_from_bands([b]))
            except Exception as e:
                # التردد مرفوض من الراوتر (غير مدعوم بهذا الفيرموير أو هذه الحالة) — تخطَّه وأكمل الباقي
                log(f"فحص الترددات: B{b} مرفوض — {str(e)[:80]}")
                sc["results"].append({"band": b, "ok": False})
                continue
            t0 = time.time()
            r = None
            while time.time() - t0 < 35 / fast:
                if sc["abort"]:
                    break
                time.sleep(2 / fast)
                try:
                    r = S.router.status()
                except Exception:
                    r = None
                    continue
                sc["status"] = f"B{b}: ينتظر الاتصال… {int(time.time() - t0)} ث"
                if r.get("connected") and r.get("lteBand") == b:
                    break
                r = None
            if sc["abort"]:
                break
            if not r:
                sc["results"].append({"band": b, "ok": False})
                continue
            sc["status"] = f"B{b}: متصل — يأخذ القراءات…"
            time.sleep(6 / fast)
            xs = []
            for _ in range(5):
                try:
                    x = S.router.status()
                    if x.get("connected") and x.get("lteBand") == b:
                        xs.append(x)
                except Exception:
                    pass
                time.sleep(2 / fast)
            if not xs:
                sc["results"].append({"band": b, "ok": False})
                continue
            avg = lambda k: (round(sum(v for v in (x.get(k) for x in xs) if v is not None) / max(1, len([1 for x in xs if x.get(k) is not None])), 1)
                             if any(x.get(k) is not None for x in xs) else None)
            m = {"band": b, "ok": True, "has5g": sum(1 for x in xs if x.get("has5g")) >= (len(xs) + 1) // 2,
                 "rsrp": avg("rsrp"), "sinr": avg("sinr"), "lteBw": avg("lteBw"), "nrRsrp": avg("nrRsrp"), "nrSinr": avg("nrSinr"),
                 "nr": next((x.get("nr") for x in xs if x.get("nr")), "")}
            m["score"] = R.score_band(m)
            sc["results"].append(m)
        sc["progress"] = 100
    except Exception as e:
        sc["status"] = "توقف: " + friendly_err(e)
    locked_now = ""
    if auto_lock and not sc["abort"]:
        good = sorted((r for r in sc["results"] if r.get("ok")), key=lambda r: -(r.get("score") or 0))
        best = [r["band"] for r in good[:max(1, min(5, top_n))]]
        if best:
            try:
                S.router.set_lte_mask(R.mask_from_bands(best))
                CFG["locked"] = best
                CFG["enforce"] = True
                save_active_profile()
                locked_now = " + ".join(f"B{b}" for b in best)
                log("الفحص التلقائي: قُفل على " + locked_now + " مع التثبيت الدائم")
                v = verify_lock(best)
                log("الفحص التلقائي — تحقق القفل: " + v)
                locked_now += " · " + v
            except Exception as e:
                sc["status"] = "انتهى الفحص لكن تعذّر القفل: " + friendly_err(e)
                log("الفحص التلقائي: تعذّر القفل — " + str(e)[:120])
    if not locked_now:
        try:
            S.router.set_lte_mask(start_mask or orig_mask())
        except Exception:
            pass
    sc["running"] = False
    if sc["abort"]:
        sc["status"] = "تم الإيقاف — رجع الراوتر لوضعه"
    elif locked_now:
        sc["status"] = "انتهى الفحص وقُفل تلقائياً على " + locked_now + " (التثبيت الدائم مفعّل)"
    elif auto_lock:
        sc["status"] = sc["status"] if "تعذّر" in sc["status"] else "انتهى الفحص — لا يوجد تردد صالح للقفل، رجع الراوتر لوضعه"
    else:
        sc["status"] = "انتهى الفحص — رجع الراوتر لوضعه، اختر الآن"
    log("انتهى فحص الترددات")


# ============================================================ web app
app = Flask(__name__, static_folder=None)


@app.errorhandler(Exception)
def api_unhandled(e):
    """أي استثناء غير ملتقط: سجّله وأرجع رسالة عربية مقروءة بدل صفحة 500 صامتة."""
    from werkzeug.exceptions import HTTPException
    if isinstance(e, HTTPException):
        return e
    import traceback
    log("خطأ داخلي غير ملتقط: " + "".join(traceback.format_exception_only(type(e), e)).strip()[:250])
    return jsonify(error="server",
                   message="خطأ داخلي في البرنامج (%s: %s) — أرسل لنا آخر سطور السجل" % (type(e).__name__, str(e)[:120])), 500
app.secret_key = CFG["secret"]
app.config.update(SESSION_COOKIE_SAMESITE="Lax", MAX_CONTENT_LENGTH=4 * 1024 ** 3, PERMANENT_SESSION_LIFETIME=30 * 86400)
FAILS: dict[str, list] = {}


def admin_required(f):
    @wraps(f)
    def w(*a, **k):
        if not session.get("admin"):
            return jsonify(error="auth"), 401
        return f(*a, **k)
    return w


def share_allowed() -> bool:
    return session.get("admin") or not CFG.get("share_pin") or session.get("share")


def need_router(f):
    @wraps(f)
    def w(*a, **k):
        if S.router is None:
            if time.time() - S.last_init < 8:
                return jsonify(error="router", message=S.error or "يتصل بالراوتر…"), 503
            ok, err = init_router()
            if not ok:
                return jsonify(error="router", message=err or "الراوتر غير مهيأ"), 503
        try:
            return f(*a, **k)
        except RuntimeError as e:
            if str(e) == "full":
                return jsonify(error="full", message="قائمة الحظر في الراوتر ممتلئة"), 400
            return jsonify(error="router", message=friendly_err(e)), 502
        except Exception as e:
            return jsonify(error="router", message=friendly_err(e)), 502
    return w


@app.after_request
def no_cache(resp):
    if request.path.startswith("/api/"):
        resp.headers["Cache-Control"] = "no-store"
    elif request.path.startswith("/web/fonts/") or request.path.endswith((".png", ".ico")):
        resp.headers["Cache-Control"] = "public, max-age=604800"
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "SAMEORIGIN"
    resp.headers["Referrer-Policy"] = "same-origin"
    # ضغط gzip للنصوص — الصفحة تنزل أسرع على الجوال والواي فاي
    try:
        ct = resp.headers.get("Content-Type", "")
        if (resp.status_code == 200 and not resp.direct_passthrough and "gzip" in request.headers.get("Accept-Encoding", "")
                and any(t in ct for t in ("text/", "json", "javascript")) and "Content-Encoding" not in resp.headers):
            import gzip
            data = resp.get_data()
            if len(data) > 1200:
                resp.set_data(gzip.compress(data, 6))
                resp.headers["Content-Encoding"] = "gzip"
                resp.headers["Vary"] = "Accept-Encoding"
                resp.headers["Content-Length"] = str(len(resp.get_data()))
    except Exception:
        pass
    return resp


# ---------- pages
def _page(name, mimetype="text/html"):
    p = WEB / name
    return Response(p.read_bytes(), mimetype=mimetype + ("; charset=utf-8" if mimetype.startswith("text") else ""))


@app.get("/")
def index():
    return _page("app.html")


@app.get("/share")
def share_page():
    return _page("share.html")


@app.get("/web/<path:p>")
def web_static(p):
    return send_from_directory(WEB, p)


@app.get("/manifest.json")
def manifest():
    return send_from_directory(WEB, "manifest.json")


# ---------- auth & setup
@app.get("/api/state")
def api_state():
    r = jsonify(app="netcenter", host=socket.gethostname(), pin_set=bool(CFG.get("pin")), configured=bool(CFG.get("router_url")), admin=bool(session.get("admin")),
                   version=VERSION, router=S.info or None, error=S.error, share_pin=bool(CFG.get("share_pin")),
                   url=f"http://{R.local_ip()}:{RUN['port'] or CFG['port']}", demo=(CFG.get("router_url") == "demo"),
                   alerts=len(S.alerts), new_router=S.new_router if session.get("admin") else None)
    r.headers["Access-Control-Allow-Origin"] = "*"  # اكتشاف الخادم من تطبيق الجوال
    return r


@app.post("/api/login")
def api_login():
    ip = request.remote_addr or "?"
    now = time.time()
    if is_remote_request():
        ip = "remote:" + (request.headers.get("Cf-Connecting-Ip") or ip)
    win, lim = (900, 3) if ip.startswith("remote:") else (300, 6)
    FAILS[ip] = [t for t in FAILS.get(ip, []) if now - t < win]
    if len(FAILS[ip]) >= lim:
        return jsonify(error="locked", message="محاولات كثيرة — انتظر 5 دقائق"), 429
    pin = str((request.json or {}).get("pin", ""))
    if not CFG.get("pin"):
        if len(pin) < 4:
            return jsonify(error="pin", message="الرمز 4 أرقام على الأقل"), 400
        CFG["pin"] = hash_pin(pin)
        CFG["pin_len"] = len(pin)
        save_json(CFG_FILE, CFG)
        log("تعيين رمز المسؤول")
    elif not check_pin(pin, CFG["pin"]):
        FAILS[ip].append(now)
        return jsonify(error="pin", message="الرمز غير صحيح"), 401
    session.permanent = True
    session["admin"] = True
    return jsonify(ok=True)


@app.post("/api/logout")
def api_logout():
    session.clear()
    return jsonify(ok=True)


@app.get("/api/detect")
@admin_required
def api_detect():
    return jsonify(R.detect_router())


@app.post("/api/setup")
@admin_required
def api_setup():
    """ربط راوتر جديد أو تحديث بيانات راوتر محفوظ (ملف لكل راوتر)."""
    j = request.json or {}
    url = (j.get("url") or "").strip() or "192.168.8.1"
    user = (j.get("user") or "admin").strip()
    pw = (j.get("password") or "").strip()
    host = url_host(url)
    fam = j.get("family")
    label = j.get("label") or ""
    if not fam and url != "demo":
        info = R.identify(host) or {}
        fam, label = info.get("family", "huawei"), label or info.get("label", "")
    existing = next((r for r in CFG["routers"] if url_host(r.get("router_url")) == host), None)
    if j.get("id"):
        existing = profile(j["id"]) or existing
    if existing:
        load_profile(existing["id"])
    else:
        save_active_profile()
        pid = "r" + secrets.token_hex(3)
        CFG["routers"].append({"id": pid})
        for k in PROFILE_KEYS:
            CFG.pop(k, None)
        CFG["active_router"] = pid
    CFG["router_url"] = url
    CFG["router_user"] = user
    CFG["router_family"] = "huawei" if url == "demo" else (fam or "huawei")
    CFG["router_label"] = label or ("Huawei 5G CPE Pro" if url == "demo" else host)
    if pw is not None and pw != "":
        store_router_password(user, pw)
    CFG.pop("orig_mask", None)
    save_active_profile()
    if S.router:
        S.router.close()
        S.router = None
    S.next_router_try = 0.0
    S.router_fails = 0
    S.auth_dead = False
    ok, err = init_router()
    if not ok:
        return jsonify(error="router", message=err), 400
    log(f"ربط الراوتر {S.info.get('name', '')}")
    S.new_router = None
    save_active_profile()
    return jsonify(ok=True, router=S.info)


@app.post("/api/router/login-test")
@admin_required
def api_router_login_test():
    """فحص تشخيصي للدخول إلى راوتر هواوي بمحاولة واحدة فقط.

    جرعة واحدة يدوية: لا ترفع عدّاد القفل إلا بمحاولة فاشلة واحدة مقصودة.
    يقبل password في الجسم لفحص كلمة جديدة قبل حفظها، وإلا يستعمل المحفوظة.
    """
    j = request.json or {}
    fam = CFG.get("router_family") or "huawei"
    if fam != "huawei":
        return jsonify(error="fam", message="الفحص متاح لراوترات هواوي حالياً"), 400
    url = CFG.get("router_url") or ""
    if not url or url == "demo":
        return jsonify(error="url", message="لا يوجد راوتر هواوي مرتبط"), 400
    user = (j.get("user") or CFG.get("router_user") or "admin").strip()
    pw = (j.get("password") or "").strip() or read_router_password()
    if not pw:
        return jsonify(error="nopass", message="لا توجد كلمة مرور محفوظة للفحص"), 400
    r = R.huawei_login_probe(url, user, pw)
    code = r.get("code") or ""
    err = r.get("error") or ""
    if r.get("login"):
        msg = "الدخول نجح بالبيانات المحفوظة — كلمة المرور صحيحة."
    elif not r.get("reachable"):
        msg = "الراوتر لا يرد — تأكد أن الجهاز متصل بشبكته وأن العنوان صحيح."
    elif code == "108006":
        msg = "الراوتر رفض اسم المستخدم (108006)."
    elif code == "108007":
        msg = "الراوتر رفض كلمة المرور (108007) — كلمة المرور المحفوظة لا تطابق كلمة مرور الراوتر فعلاً."
    elif code:
        msg = "الراوتر رفض الدخول برمز " + code + " — انتظر انتهاء القفل المؤقت ثم أعد الفحص."
    elif "100002" in err:
        msg = "الراوتر أجاب برفض عام (100002) — غالباً قفل مؤقت من محاولات سابقة، انتظر حتى ينتهي."
    else:
        msg = "تعذّر الدخول والسبب غير محدد — أعد الفحص بعد انتهاء القفل المؤقت."
    if r.get("login") and r.get("nr_lock") is True:
        msg += " وفحص 5G: راوترك يدعم قفل ترددات الجيل الخامس مباشرة (net/lock-freq) — نضيفها لك في الإصدار القادم."
    elif r.get("login") and r.get("nr_lock") is False:
        msg += " وفحص 5G: راوترك لا يتيح قفل ترددات الجيل الخامس مباشرة — تردد n78 يتبع تردد 4G المقفل تلقائياً."
    r["message"] = msg
    if r.get("login"):
        S.auth_dead = False
        S.next_router_try = 0.0
        init_router()
    return jsonify(r)


@app.get("/api/routers")
@admin_required
def api_routers():
    act = CFG.get("active_router")
    lst = [{"id": r["id"], "label": r.get("router_label") or url_host(r.get("router_url")), "url": r.get("router_url"),
            "host": url_host(r.get("router_url")), "user": r.get("router_user"), "family": r.get("router_family", "huawei"),
            "active": r["id"] == act, "locked": r.get("locked") or []} for r in CFG["routers"]]
    host = url_host(CFG.get("router_url"))
    login = f"http://{host}/" if host and host != "demo" else "http://192.168.8.1/"
    return jsonify(routers=lst, active=act, gateway=S.gateway, new_router=S.new_router, login=login,
                   connected=S.router is not None, error=S.error)


@app.post("/api/routers/select")
@admin_required
def api_router_select():
    pid = (request.json or {}).get("id")
    if not profile(pid):
        return jsonify(error="id", message="غير موجود"), 404
    load_profile(pid)
    if S.router:
        S.router.close()
    S.router = None
    S.auth_dead = False
    ok, err = init_router()
    log("التبديل إلى " + (CFG.get("router_label") or CFG.get("router_url")))
    return jsonify(ok=ok, message=err)


@app.post("/api/routers/delete")
@admin_required
def api_router_delete():
    pid = (request.json or {}).get("id")
    if pid == CFG.get("active_router"):
        return jsonify(error="active", message="لا يمكن حذف الراوتر الحالي — بدّل إلى غيره أولاً"), 400
    CFG["routers"] = [r for r in CFG["routers"] if r["id"] != pid]
    save_json(CFG_FILE, CFG)
    return jsonify(ok=True)


@app.get("/api/routers/cred")
@admin_required
def api_router_cred():
    """بيانات دخول الراوتر الحالي لنسخها في صفحة الراوتر (للمسؤول فقط)."""
    return jsonify(user=CFG.get("router_user") or "admin", password=read_router_password())


# ---------- alerts
@app.get("/api/alerts")
@admin_required
def api_alerts():
    return jsonify(active=list(S.alerts.values()), log=S.alert_log[:60], settings=CFG.get("alerts"), check=S.check)


@app.post("/api/alerts/settings")
@admin_required
def api_alert_settings():
    j = request.json or {}
    A = CFG.setdefault("alerts", {})
    for k, cast in (("enabled", bool), ("no5g", bool), ("min_sinr", float), ("min_mbps", float), ("check_min", float)):
        if k in j:
            A[k] = cast(j[k])
    save_json(CFG_FILE, CFG)
    return jsonify(ok=True)


@app.post("/api/alerts/check")
@admin_required
def api_alert_check():
    S.last_check = time.time()
    light_speed_check()
    return jsonify(ok=True, check=S.check, active=list(S.alerts.values()))


@app.post("/api/alerts/dismiss")
@admin_required
def api_alert_dismiss():
    S.alerts.pop((request.json or {}).get("key"), None)
    return jsonify(ok=True)


# ---------- backup / restore
@app.get("/api/backup")
@admin_required
def api_backup():
    save_active_profile()
    live = {}
    if S.router is not None:
        try:
            live["devices"] = [{"mac": d["mac"], "name": d.get("name"), "static": d.get("static"), "blocked": d.get("blocked")}
                               for d in S.router.devices()]
        except Exception:
            pass
        try:
            live["wifi"] = S.router.wifi()
        except Exception:
            pass
        try:
            live["dhcp"] = S.router.dhcp()
        except Exception:
            pass
    keep = ("routers", "active_router", "enforce", "watchdog", "alerts", "share_dir", "share_pin", "share_upload")
    data = {"app": "NetCenter", "version": VERSION, "created": datetime.now().isoformat(timespec="seconds"),
            "settings": {k: CFG.get(k) for k in keep}, "devices_meta": DEVMETA, "router_state": live,
            "note": "كلمات مرور الراوترات لا تُحفظ في النسخة لأسباب أمنية"}
    for r in data["settings"].get("routers") or []:
        r.pop("router_pass_obf", None)
    buf = io.BytesIO(json.dumps(data, ensure_ascii=False, indent=2).encode("utf-8"))
    return send_file(buf, as_attachment=True, download_name=f"NetCenter-backup-{datetime.now():%Y-%m-%d}.json", mimetype="application/json")


@app.post("/api/restore")
@admin_required
def api_restore():
    f = request.files.get("file")
    try:
        data = json.load(f) if f else (request.json or {}).get("data")
        assert data and data.get("app") == "NetCenter"
    except Exception:
        return jsonify(error="file", message="الملف ليس نسخة احتياطية من مركز الشبكة"), 400
    st = data.get("settings") or {}
    for k in ("enforce", "watchdog", "alerts", "share_pin", "share_upload"):
        if k in st:
            CFG[k] = st[k]
    known = {r["id"] for r in CFG["routers"]}
    for r in st.get("routers") or []:
        if r.get("id") not in known:
            CFG["routers"].append(r)
    DEVMETA.update(data.get("devices_meta") or {})
    save_json(DEV_FILE, DEVMETA)
    save_json(CFG_FILE, CFG)
    applied = []
    apply = str(request.form.get("apply") if f else (request.json or {}).get("apply")).lower() in ("1", "true")
    if apply and S.router is not None:
        prof = next((r for r in st.get("routers") or [] if r.get("id") == CFG.get("active_router")), None)
        caps = getattr(S.router, "caps", {})
        if prof and prof.get("locked") and caps.get("bands"):
            try:
                S.router.set_lte_mask(R.mask_from_bands(prof["locked"]))
                CFG["locked"] = prof["locked"]
                applied.append("الترددات")
            except Exception:
                pass
        for d in (data.get("router_state") or {}).get("devices") or []:
            try:
                if d.get("static") and caps.get("static"):
                    S.router.set_static(d["mac"], d["static"]["ip"])
                    applied.append("IP " + d["static"]["ip"])
                if d.get("blocked") and caps.get("block"):
                    S.router.set_block(d["mac"], d.get("name") or "", True)
                    applied.append("حظر " + (d.get("name") or d["mac"]))
            except Exception:
                pass
        save_active_profile()
    log("استعادة نسخة احتياطية" + (" وتطبيقها على الراوتر" if applied else ""))
    return jsonify(ok=True, applied=applied)


@app.post("/api/settings")
@admin_required
def api_settings():
    j = request.json or {}
    if "share_dir" in j and j["share_dir"]:
        p = Path(j["share_dir"]).expanduser()
        p.mkdir(parents=True, exist_ok=True)
        CFG["share_dir"] = str(p)
    if "share_pin" in j:
        CFG["share_pin"] = str(j["share_pin"] or "")
    if "share_upload" in j:
        CFG["share_upload"] = bool(j["share_upload"])
    if "watchdog" in j:
        CFG["watchdog"] = bool(j["watchdog"])
    if j.get("new_pin"):
        if len(str(j["new_pin"])) < 4:
            return jsonify(error="pin", message="الرمز 4 أرقام على الأقل"), 400
        CFG["pin"] = hash_pin(str(j["new_pin"]))
        CFG["pin_len"] = len(str(j["new_pin"]))
    save_json(CFG_FILE, CFG)
    return jsonify(ok=True)


@app.get("/api/settings")
@admin_required
def api_settings_get():
    return jsonify(share_dir=CFG["share_dir"], share_pin=CFG.get("share_pin", ""), share_upload=CFG.get("share_upload", True),
                   watchdog=CFG.get("watchdog", True), router_url=CFG.get("router_url", ""), router_user=CFG.get("router_user", "admin"),
                   pass_store=CFG.get("router_pass_store", ""), url=f"http://{R.local_ip()}:{RUN['port'] or CFG['port']}")


@app.get("/api/qr")
def api_qr():
    url = f"http://{R.local_ip()}:{RUN['port'] or CFG['port']}" + (request.args.get("p") or "")
    try:
        import segno
        buf = io.BytesIO()
        segno.make(url, error="m").save(buf, kind="svg", scale=6, border=2, dark="#0e1a2b")
        return Response(buf.getvalue(), mimetype="image/svg+xml")
    except Exception:
        abort(404)


# ---------- network
@app.get("/api/status")
@admin_required
@need_router
def api_status():
    st = S.last or S.router.status()
    host = url_host(CFG.get("router_url"))
    return jsonify(status=st, info=S.info, locked=is_locked(st), lockedBands=CFG.get("locked") or [],
                   allowed=S.allowed, bandInfo=R.BAND_INFO, scan={k: v for k, v in S.scan.items() if k != "abort"},
                   watchdog=CFG.get("watchdog", True), enforce=CFG.get("enforce", True), error=S.error,
                   caps=getattr(S.router, "caps", {}), family=CFG.get("router_family", "huawei"),
                   login=f"http://{host}/" if host and host != "demo" else "http://192.168.8.1/",
                   alerts=list(S.alerts.values()), check=S.check, new_router=S.new_router)


@app.get("/api/history")
@admin_required
def api_history():
    mins = int(request.args.get("m", 30))
    cut = time.time() - mins * 60
    pts = [h for h in S.hist if h["t"] >= cut]
    step = max(1, len(pts) // 360)
    return jsonify(points=pts[::step])


def verify_lock(bands):
    """بعد القفل: ينتظر عودة الاتصال ويقرأ الحالة الفعلية من الراوتر (القفل والدمج قرارهما النهائي للراوتر والشبكة).

    إيقاع هادئ عمداً: الراوتر يقطع الاتصال أثناء التبديل، والإلحاح بالقراءة يستفز حماية قفل الدخول.
    """
    t0 = time.time()
    while time.time() - t0 < 30:
        time.sleep(4)
        if getattr(S, "auth_dead", False):
            return "تعذّر التحقق: توقفت محاولات الدخول للراوتر — أعد الربط ثم جرّب."
        try:
            st = S.router.status()
        except Exception:
            continue
        if st.get("connected"):
            cur = st.get("lteBand")
            fiveg = (" + 5G " + st["nr"]) if st.get("has5g") and st.get("nr") else (" + 5G" if st.get("has5g") else "")
            bw = f" بعرض {st['lteBw']:g}MHz" if st.get("lteBw") else ""
            if cur in (bands or []):
                return f"متصل الآن على B{cur}{fiveg}{bw} — القفل مثبّت ضمن مجموعتك."
            return f"متصل الآن على B{cur}{fiveg}{bw} — الراوتر اختار تردداً خارج مجموعتك المقفلة."
    return "تعذّرت قراءة الحالة من الراوتر بعد القفل."


@app.post("/api/bands")
@admin_required
@need_router
def api_bands():
    j = request.json or {}
    if j.get("auto"):
        restore_auto("يدوي")
        return jsonify(ok=True)
    bands = sorted({int(b) for b in j.get("bands", []) if int(b) in S.allowed})
    if not bands:
        return jsonify(error="bands", message="اختر تردداً واحداً على الأقل"), 400
    if not CFG.get("orig_mask"):
        CFG["orig_mask"] = S.router.status().get("lteMask") or S.default_mask
    try:
        S.router.set_lte_mask(R.mask_from_bands(bands))
    except Exception as e:
        log("الراوتر رفض قفل الترددات " + "+".join(f"B{b}" for b in bands) + " — " + str(e)[:150])
        return jsonify(error="reject",
                       message="الراوتر رفض هذه المجموعة: " + friendly_err(e) + " — جرّب ترددين فقط أو مجموعة أخرى"), 400
    CFG["locked"] = bands
    save_active_profile()
    log("قفل الترددات على " + " + ".join(f"B{b}" for b in bands))
    v = verify_lock(bands)
    log("تحقق القفل: " + v)
    return jsonify(ok=True, verify=v)


@app.post("/api/scan")
@admin_required
@need_router
def api_scan():
    j = request.json or {}
    if j.get("stop"):
        S.scan["abort"] = True
        return jsonify(ok=True)
    if S.scan["running"]:
        return jsonify(error="busy", message="الفحص يعمل الآن"), 409
    if SPEED.get("running"):
        return jsonify(error="busy", message="قياس السرعة يعمل الآن — أعد الفحص بعد انتهائه"), 409
    auto_lock = bool(j.get("auto_lock"))
    top_n = int(j.get("top_n") or 3)
    bands = [int(b) for b in j.get("bands", []) if int(b) in S.allowed]
    if j.get("all"):
        bands = list(S.allowed)
    if auto_lock and not bands:
        bands = [b for b in COMMON_SA if b in S.allowed] or list(S.allowed)
    if not bands:
        return jsonify(error="bands", message="اختر تردداً واحداً على الأقل"), 400
    fast = 8.0 if CFG.get("router_url") == "demo" else 1.0
    threading.Thread(target=run_scan, args=(bands, fast, auto_lock, top_n), daemon=True).start()
    return jsonify(ok=True, bands=bands)


@app.post("/api/enforce")
@admin_required
def api_enforce():
    CFG["enforce"] = bool((request.json or {}).get("on"))
    save_active_profile()
    return jsonify(ok=True)


@app.post("/api/watchdog")
@admin_required
def api_watchdog():
    CFG["watchdog"] = bool((request.json or {}).get("on"))
    save_json(CFG_FILE, CFG)
    return jsonify(ok=True)


# ---------- devices
def dev_kind(name: str) -> str:
    n = (name or "").lower()
    import re
    if re.search(r"print|laserjet|deskjet|officejet|canon|epson|brother", n): return "printer"
    if re.search(r"iphone|ipad", n): return "iphone"
    if re.search(r"samsung|galaxy|sm-|redmi|poco|xiaomi|oppo|vivo|huawei|honor|realme|infinix|tecno|android|-a\d{2}|a\d{2}$", n): return "phone"
    if re.search(r"desktop|laptop|pc-|win|dell|hp-|lenovo|asus|macbook|imac", n): return "pc"
    if re.search(r"tv|roku|firestick|chromecast|shield", n): return "tv"
    if re.search(r"cam|cctv|hik|dahua|ezviz", n): return "camera"
    return "other"


def refresh_devices():
    devs = S.router.devices()
    # أجهزة اكتشفها مسح الشبكة ولم يذكرها الراوتر
    known = {d["mac"] for d in devs}
    for mac, d in S.lanscan.items():
        if mac not in known and mac != "SELF":
            devs.append(dict(d, scanned=True))
    for d in devs:
        d["vendor"] = SV.vendor(d.get("mac", ""))
    S.devcache, S.devcache_t = devs, time.time()
    return devs


def devpoller():
    while True:
        try:
            if S.router is not None and not S.scan["running"]:
                refresh_devices()
            if CFG.get("router_url") not in (None, "", "demo") and time.time() - S.lanscan_t > 300:
                S.lanscan_t = time.time()
                for d in R.lan_scan():
                    if d.get("mac") and d["mac"] != "SELF":
                        S.lanscan[d["mac"]] = d
        except Exception:
            pass
        time.sleep(12)


@app.get("/api/devices")
@admin_required
@need_router
def api_devices():
    fresh = request.args.get("fresh") == "1"
    devs = refresh_devices() if (fresh or not S.devcache or time.time() - S.devcache_t > 30) else [dict(d) for d in S.devcache]
    now = time.time()
    changed = False
    for d in devs:
        meta = DEVMETA.setdefault(d["mac"], {"first": now})
        if d.get("active") and not d.get("blocked"):
            meta["last"] = now
            changed = True
        if d.get("name"):
            meta["host"] = d["name"]
        d["alias"] = meta.get("alias", "")
        d["kind"] = meta.get("kind") or dev_kind(d.get("name") or meta.get("host", "")) if (meta.get("kind") or dev_kind(d.get("name") or meta.get("host", "")) != "other") else (SV.kind_from_vendor(d.get("vendor")) or "other")
        d["first"] = meta.get("first")
        d["last"] = meta.get("last")
        d["new"] = now - meta.get("first", now) < 24 * 3600
    if changed:
        save_json(DEV_FILE, DEVMETA)
    devs.sort(key=lambda d: (not d.get("active"), [int(x) if x.isdigit() else 0 for x in (d.get("ip") or "999").split(".")]))
    caps = getattr(S.router, "caps", {})
    try:
        dh = S.router.dhcp()
    except Exception:
        dh = None
    return jsonify(devices=devs, caps=caps, dhcp=dh)


@app.post("/api/devices/block")
@admin_required
@need_router
def api_block():
    j = request.json or {}
    mac = R.norm_mac(j["mac"]) or j["mac"]
    S.router.set_block(mac, j.get("name", ""), bool(j.get("block")))
    if j.get("block"):
        SCHED["manual_blocked"][mac] = j.get("name", "")
    else:
        SCHED["manual_blocked"].pop(mac, None)
    sched_save()
    log(("حظر " if j.get("block") else "فك حظر ") + (j.get("name") or mac))
    return jsonify(ok=True)


@app.post("/api/devices/meta")
@admin_required
def api_meta():
    j = request.json or {}
    mac = R.norm_mac(j.get("mac"))
    m = DEVMETA.setdefault(mac, {"first": time.time()})
    if "alias" in j:
        m["alias"] = str(j["alias"])[:40]
    if "kind" in j:
        m["kind"] = str(j["kind"])[:20]
    save_json(DEV_FILE, DEVMETA)
    return jsonify(ok=True)


@app.post("/api/devices/static")
@admin_required
@need_router
def api_static():
    j = request.json or {}
    ip = (j.get("ip") or "").strip() or None
    if ip:
        parts = ip.split(".")
        if len(parts) != 4 or not all(p.isdigit() and 0 <= int(p) <= 255 for p in parts):
            return jsonify(error="ip", message="عنوان IP غير صحيح"), 400
    S.router.set_static(j["mac"], ip)
    log(("حجز IP " + ip + " لـ " if ip else "إلغاء IP الثابت لـ ") + (j.get("name") or j["mac"]))
    return jsonify(ok=True)


# ---------- wifi / router
@app.get("/api/wifi")
@admin_required
@need_router
def api_wifi():
    return jsonify(S.router.wifi())


@app.post("/api/wifi/radio")
@admin_required
@need_router
def api_radio():
    j = request.json or {}
    S.router.set_radio(j.get("radio"), bool(j.get("on")))
    log(f"شبكة {j.get('radio')} غيغاهرتز: " + ("تشغيل" if j.get("on") else "إيقاف"))
    return jsonify(ok=True)


@app.post("/api/router/reboot")
@admin_required
@need_router
def api_reboot():
    S.router.reboot()
    log("إعادة تشغيل الراوتر")
    S.router = None
    return jsonify(ok=True)


@app.get("/api/events")
@admin_required
def api_events():
    return jsonify(events=S.events[:100])


@app.get("/api/log.csv")
@admin_required
def api_logcsv():
    f = DATA / f"log-{datetime.now():%Y-%m}.csv"
    if not f.exists():
        abort(404)
    return send_file(f, as_attachment=True, download_name=f.name)


# ---------- speed test (from this PC through the router)
SPEED = {"running": False, "mbps": None, "progress": 0, "t": None, "error": None}

SPEED_SOURCES = [
    ("Cloudflare", "https://speed.cloudflare.com/__down?bytes=25000000"),
    ("OVH", "https://proof.ovh.net/files/100Mb.dat"),
    ("Hetzner", "https://ash-speed.hetzner.com/100MB.bin"),
]


def measure_speed(budget=12.0, on_progress=None):
    """قياس التحميل من عدة مصادر بالترتيب: يقبل القياس الجزئي ويرجع (mbps, error)."""
    total, t0, last_err = 0, time.time(), ""
    for name, url in SPEED_SOURCES:
        if time.time() - t0 >= budget:
            break
        try:
            sep = "&r=" if "?" in url else "?r="
            with urllib.request.urlopen(url + sep + str(time.time()), timeout=12) as r:
                while time.time() - t0 < budget:
                    chunk = r.read(262144)
                    if not chunk:
                        break
                    total += len(chunk)
                    if on_progress:
                        on_progress(total, t0)
        except Exception as e:
            last_err = "%s — %s: %s" % (name, type(e).__name__, str(e)[:100])
            if total >= 2_000_000:  # قياس جزئي كافٍ قبل انقطاع المصدر
                break
            continue
    el = time.time() - t0
    if total >= 2_000_000:
        return round(total * 8 / max(0.01, el) / 1e6, 1), ""
    return None, last_err or "لم تصل أي بيانات من مصادر القياس"


def run_speed():
    SPEED.update(running=True, progress=0, mbps=None, error=None)
    def prog(total, start):
        el = time.time() - start
        SPEED["mbps"] = round(total * 8 / max(0.01, el) / 1e6, 1)
        SPEED["progress"] = min(100, round(el / 12 * 100))
    mbps, err = measure_speed(12.0, prog)
    SPEED["mbps"] = mbps if mbps is not None else -1
    SPEED["error"] = err or None
    SPEED.update(running=False, progress=100, t=time.time())
    log(f"قياس السرعة: {SPEED['mbps']} ميجابت/ث" + (f" — السبب: {err}" if err else ""))


@app.post("/api/speedtest")
@admin_required
def api_speed_start():
    if S.scan["running"]:
        return jsonify(error="busy", message="فحص الترددات يعمل الآن ويقطع الاتصال — أعد القياس بعد انتهائه"), 409
    if not SPEED["running"]:
        threading.Thread(target=run_speed, daemon=True).start()
    return jsonify(ok=True)


@app.get("/api/speedtest")
@admin_required
def api_speed():
    return jsonify(SPEED)


# ============================================================ file sharing
def share_root() -> Path:
    p = Path(CFG["share_dir"])
    p.mkdir(parents=True, exist_ok=True)
    return p.resolve()


def safe_path(rel: str) -> Path:
    root = share_root()
    p = (root / (rel or "").lstrip("/\\")).resolve()
    if p != root and root not in p.parents:
        abort(403)
    return p


@app.post("/api/share/login")
def share_login():
    pin = str((request.json or {}).get("pin", ""))
    if CFG.get("share_pin") and hmac.compare_digest(pin, CFG["share_pin"]):
        session.permanent = True
        session["share"] = True
        return jsonify(ok=True)
    return jsonify(error="pin", message="الرمز غير صحيح"), 401


@app.get("/api/share/list")
def share_list():
    if not share_allowed():
        return jsonify(error="auth"), 401
    p = safe_path(request.args.get("path", ""))
    if not p.is_dir():
        abort(404)
    items = []
    for c in sorted(p.iterdir(), key=lambda x: (not x.is_dir(), x.name.lower())):
        if c.name.startswith("."):
            continue
        st = c.stat()
        items.append({"name": c.name, "dir": c.is_dir(), "size": st.st_size if c.is_file() else None, "mtime": st.st_mtime})
    rel = str(p.relative_to(share_root())).replace("\\", "/")
    usage = shutil.disk_usage(share_root())
    return jsonify(path="" if rel == "." else rel, items=items, admin=bool(session.get("admin")),
                   upload=bool(CFG.get("share_upload") or session.get("admin")), free=usage.free, printing=True)


@app.get("/api/share/file")
def share_file():
    if not share_allowed():
        abort(401)
    p = safe_path(request.args.get("path", ""))
    if not p.is_file():
        abort(404)
    return send_file(p, as_attachment=request.args.get("dl") == "1", download_name=p.name, conditional=True)


@app.post("/api/share/upload")
def share_upload():
    if not share_allowed() or not (CFG.get("share_upload") or session.get("admin")):
        return jsonify(error="auth"), 401
    d = safe_path(request.form.get("path", ""))
    d.mkdir(parents=True, exist_ok=True)
    saved = []
    for f in request.files.getlist("files"):
        name = Path(f.filename or "file").name.replace("..", "_")
        if not name:
            continue
        dest = d / name
        i = 1
        while dest.exists():
            dest = d / f"{Path(name).stem} ({i}){Path(name).suffix}"
            i += 1
        f.save(dest)
        saved.append(dest.name)
    if saved:
        log(f"رفع {len(saved)} ملف من {request.remote_addr}")
    return jsonify(ok=True, saved=saved)


@app.post("/api/share/mkdir")
def share_mkdir():
    if not share_allowed() or not (CFG.get("share_upload") or session.get("admin")):
        return jsonify(error="auth"), 401
    j = request.json or {}
    name = Path(str(j.get("name", ""))).name.strip()
    if not name:
        return jsonify(error="name"), 400
    safe_path(os.path.join(j.get("path", ""), name)).mkdir(parents=True, exist_ok=True)
    return jsonify(ok=True)


@app.post("/api/share/delete")
@admin_required
def share_delete():
    p = safe_path((request.json or {}).get("path", ""))
    if p == share_root():
        abort(403)
    if p.is_dir():
        shutil.rmtree(p)
    elif p.exists():
        p.unlink()
    log("حذف " + p.name)
    return jsonify(ok=True)


# ============================================================ printing (through this PC)
def list_printers() -> list[dict]:
    if IS_WIN:
        try:
            out = subprocess.run(["powershell", "-NoProfile", "-Command",
                                  "Get-CimInstance Win32_Printer | Select-Object Name,Default,WorkOffline,PrinterStatus,PortName | ConvertTo-Json"],
                                 capture_output=True, text=True, timeout=15, errors="ignore").stdout
            data = json.loads(out or "[]")
            data = data if isinstance(data, list) else [data]
            return [{"name": p.get("Name"), "default": bool(p.get("Default")), "offline": bool(p.get("WorkOffline")),
                     "port": p.get("PortName") or ""} for p in data if p.get("Name")]
        except Exception:
            return []
    try:
        out = subprocess.run(["lpstat", "-p", "-d"], capture_output=True, text=True, timeout=5).stdout
        dflt = (out.split("system default destination:")[-1].strip() if "default destination" in out else "")
        return [{"name": l.split()[1], "default": l.split()[1] == dflt, "offline": "disabled" in l, "port": ""}
                for l in out.splitlines() if l.startswith("printer ")]
    except Exception:
        return []


@app.get("/api/printers")
def api_printers():
    if not share_allowed():
        return jsonify(error="auth"), 401
    return jsonify(printers=list_printers(), os=platform.system())


@app.post("/api/print")
def api_print():
    if not share_allowed():
        return jsonify(error="auth"), 401
    printer = request.form.get("printer") or ""
    copies = max(1, min(20, int(request.form.get("copies") or 1)))
    qdir = DATA / "print-queue"
    qdir.mkdir(exist_ok=True)
    f = request.files.get("file")
    rel = request.form.get("path")
    if f:
        import re as _re
        base = _re.sub(r"[^\w.\- ()؀-ۿ]", "_", Path(f.filename or "file").name)[:120] or "file"
        dest = qdir / f"{int(time.time())}-{base}"
        f.save(dest)
    elif rel:
        dest = safe_path(rel)
    else:
        return jsonify(error="file", message="لا يوجد ملف"), 400
    ext = dest.suffix.lower()
    try:
        for _ in range(copies):
            if IS_WIN:
                if printer:
                    if printer not in [p["name"] for p in list_printers()]:
                        return jsonify(error="print", message="الطابعة غير موجودة"), 400
                    env = dict(os.environ, NC_FILE=str(dest), NC_PRN=printer)
                    subprocess.run(["powershell", "-NoProfile", "-Command",
                                    "Start-Process -FilePath $env:NC_FILE -Verb PrintTo -ArgumentList ('\"' + $env:NC_PRN + '\"') -WindowStyle Hidden"],
                                   timeout=30, check=False, env=env)
                else:
                    os.startfile(str(dest), "print")  # type: ignore[attr-defined]
            else:
                cmd = ["lp"] + (["-d", printer] if printer else []) + [str(dest)]
                subprocess.run(cmd, timeout=30, check=True)
        log(f"طباعة {dest.name} × {copies} على {printer or 'الطابعة الافتراضية'} من {request.remote_addr}")
        return jsonify(ok=True)
    except Exception as e:
        return jsonify(error="print", message=f"تعذّرت الطباعة: {e}. تأكد أن نوع الملف ({ext}) له برنامج يفتحه على هذا الكمبيوتر."), 500


@app.post("/api/printers/test")
@admin_required
def api_print_test():
    name = (request.json or {}).get("name", "")
    if IS_WIN and name and name in [p["name"] for p in list_printers()]:
        subprocess.Popen(["rundll32", "printui.dll,PrintUIEntry", "/k", "/n", name])
        log("صفحة اختبار للطابعة " + name)
        return jsonify(ok=True)
    return jsonify(error="os", message="صفحة الاختبار على ويندوز فقط"), 400


# ============================================================ server PC: info, shares, printers, services
def srv_call(fn):
    try:
        return fn()
    except RuntimeError as e:
        return jsonify(error="server", message=str(e)), 400
    except Exception as e:
        return jsonify(error="server", message=SV.clean_err(str(e))), 500


@app.get("/api/server")
@admin_required
def api_server():
    if CFG.get("router_url") == "demo" and not getattr(SRV, "demo", False) and not SV.IS_WIN:
        pass
    return srv_call(lambda: jsonify(info=SRV.info(), roles=SRV.roles(), shares=SRV.shares(), printers=SRV.printers(),
                                    jobs=[{k: j[k] for k in ("id", "title", "running", "ok")} for j in list(SV.JOBS.values())[-5:]]))


@app.post("/api/server/share")
@admin_required
def api_share_create():
    j = request.json or {}
    name = (j.get("name") or "").strip()
    path = (j.get("path") or "").strip() or str(Path(CFG["share_dir"]).parent / name)
    if not SV.NAME_RX.match(name):
        return jsonify(error="name", message="اسم المشاركة: حروف وأرقام ومسافات فقط (40 حرفاً)"), 400
    acct = ""
    if j.get("who") == "netshare":
        ensure_share_user()
        acct = CFG["wg"]["user"]

    def go():
        unc = SRV.share_create(name, path, "read" if j.get("access") == "read" else "full", acct)
        log(f"إنشاء مشاركة {unc}")
        return jsonify(ok=True, unc=unc)
    return srv_call(go)


@app.post("/api/server/share/delete")
@admin_required
def api_share_delete():
    name = (request.json or {}).get("name", "")
    def go():
        SRV.share_delete(name)
        CFG["wg"]["drives"] = [d for d in CFG["wg"]["drives"] if d["share"] != name]
        save_json(CFG_FILE, CFG)
        log("حذف مشاركة " + name)
        return jsonify(ok=True)
    return srv_call(go)


def ensure_share_user():
    wg = CFG["wg"]
    if not wg.get("pass_obf"):
        pw = "Nc" + secrets.token_hex(5) + "!9"
        SRV.share_user(wg["user"], pw)
        key = hashlib.sha256(CFG["secret"].encode()).digest()
        wg["pass_obf"] = base64.b64encode(bytes(b ^ key[i % len(key)] for i, b in enumerate(pw.encode()))).decode()
        save_json(CFG_FILE, CFG)
        log(f"إنشاء حساب الوصول للمشاركات {wg['user']}")


def share_pass() -> str:
    obf = CFG["wg"].get("pass_obf")
    if not obf:
        return ""
    key = hashlib.sha256(CFG["secret"].encode()).digest()
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(base64.b64decode(obf))).decode()


@app.post("/api/server/printer")
@admin_required
def api_server_printer():
    j = request.json or {}
    def go():
        if j.get("add_ip"):
            ip = j["add_ip"].strip()
            if not re.match(r"^(\d{1,3}\.){3}\d{1,3}$", ip):
                return jsonify(error="ip", message="عنوان IP غير صحيح"), 400
            drv = SRV.printer_add_ip(ip, (j.get("name") or f"Printer {ip}")[:40])
            log(f"إضافة طابعة شبكية {ip}")
            return jsonify(ok=True, driver=drv)
        SRV.printer_share(j["name"], j.get("share") or "", bool(j.get("on")))
        log(("مشاركة الطابعة " if j.get("on") else "إلغاء مشاركة الطابعة ") + j["name"])
        return jsonify(ok=True)
    return srv_call(go)


@app.post("/api/check")
@admin_required
def api_check():
    """فحص اتصال جهاز: ping + منافذ المشاركة والطابعة وسطح المكتب البعيد."""
    ip = ((request.json or {}).get("ip") or "").strip()
    if not re.match(r"^(\d{1,3}\.){3}\d{1,3}$", ip):
        return jsonify(error="ip", message="عنوان IP غير صحيح"), 400
    if CFG.get("router_url") == "demo":
        r = {"ip": ip, "online": True, "ms": round(random.uniform(1, 9), 1), "ports": {"445": ip.endswith(("101", "170")), "3389": ip.endswith("101"),
             "9100": ip.endswith(".50"), "631": ip.endswith(".50"), "80": ip.endswith(".50"), "1433": False}, "t": time.time()}
        r["printer"], r["smb"] = r["ports"]["9100"], r["ports"]["445"]
    else:
        r = SV.check_host(ip)
    CHECKS[ip] = r
    return jsonify(r)


@app.post("/api/server/role")
@admin_required
def api_role():
    j = request.json or {}
    role = j.get("role")
    if role == "sql":
        sa = j.get("sa") or ""
        if j.get("action") in ("install", "configure") and (len(sa) < 8 or not re.search(r"\d", sa) or not re.search(r"[A-Za-z]", sa)):
            return jsonify(error="pw", message="كلمة مرور sa: 8 أحرف على الأقل، فيها حروف وأرقام"), 400
        if j.get("action") == "install":
            if not j.get("accept"):
                return jsonify(error="terms", message="يجب الموافقة على شروط ترخيص Microsoft SQL Server Express"), 400
            jid = SV.start_job("تثبيت SQL Server Express", SRV.install_sql, sa)
        elif j.get("action") == "configure":
            jid = SV.start_job("تهيئة SQL Server", SRV.configure_sql, sa)
        elif j.get("action") == "db":
            return srv_call(lambda: (SRV.sql_create_db(j.get("db", "")), log("إنشاء قاعدة بيانات " + j.get("db", "")), jsonify(ok=True))[2])
        elif j.get("action") == "dbs":
            return srv_call(lambda: jsonify(dbs=SRV.sql_dbs(), backup=CFG.get("sqlbackup", {})))
        elif j.get("action") == "login":
            return srv_call(lambda: (SRV.sql_login(j.get("db", ""), j.get("user", ""), j.get("password", ""), j.get("perm", "rw")),
                                     log(f"مستخدم SQL {j.get('user')} على {j.get('db')}"), jsonify(ok=True))[2])
        elif j.get("action") == "backup":
            folder = str(j.get("folder") or CFG.get("sqlbackup", {}).get("folder") or str(Path.home() / "NetCenter-Backups"))[:200]
            return srv_call(lambda: (lambda f: (log("نسخة احتياطية: " + f), jsonify(ok=True, file=f))[1])(SRV.sql_backup_now(j.get("db", ""), folder)))
        elif j.get("action") == "schedule":
            folder = str(j.get("folder") or str(Path.home() / "NetCenter-Backups"))[:200]
            db, hour = j.get("db", ""), int(j.get("hour") or 2)
            exe = sys.executable if getattr(sys, "frozen", False) else f'"{sys.executable}" "{Path(__file__).resolve()}"'
            if getattr(sys, "frozen", False):
                exe = f'"{exe}"'
            cmd = f'{exe} --sql-backup {db} "{folder}"'

            def do():
                SRV.sql_backup_schedule(db, folder, hour, cmd)
                CFG["sqlbackup"] = {"db": db, "folder": folder, "hour": hour}
                save_json(CFG_FILE, CFG)
                log(f"جدولة نسخ احتياطي يومي لـ {db} الساعة {hour}:00")
                return jsonify(ok=True)
            return srv_call(do)
        else:
            return jsonify(error="action"), 400
        log("بدء: " + SV.JOBS[jid]["title"])
        return jsonify(ok=True, job=jid)
    if role == "iis" and j.get("action") == "install":
        jid = SV.start_job("تجهيز خادم الويب IIS", SRV.install_iis, j.get("folder") or "")
        log("بدء: تجهيز خادم الويب")
        return jsonify(ok=True, job=jid)
    return jsonify(error="role"), 400


@app.get("/api/job/<jid>")
@admin_required
def api_job(jid):
    J = SV.JOBS.get(jid)
    if not J:
        abort(404)
    return jsonify({k: J[k] for k in ("id", "title", "running", "ok", "log")})


# ============================================================ workgroup & join agent
def wg_public() -> dict:
    wg = dict(CFG["wg"])
    wg.pop("pass_obf", None)
    wg["has_user"] = bool(CFG["wg"].get("pass_obf"))
    base = f"http://{R.local_ip()}:{RUN['port'] or CFG['port']}"
    wg["join_url"] = f"{base}/join?t={wg['token']}"
    return wg


@app.get("/api/workgroup")
@admin_required
def api_workgroup():
    now = time.time()
    agents = sorted(AGENTS.values(), key=lambda a: -a.get("t", 0))
    for a in agents:
        a["check"] = CHECKS.get(a.get("ip"))
    try:
        sinfo = SRV.info()
    except Exception:
        sinfo = {}
    return jsonify(wg=wg_public(), agents=agents, server=sinfo, shares=[s["name"] for s in safe(lambda: SRV.shares(), [])],
                   printers=[p for p in safe(lambda: SRV.printers(), []) if p.get("shared")])


def safe(fn, default):
    try:
        return fn()
    except Exception:
        return default


@app.post("/api/workgroup")
@admin_required
def api_workgroup_set():
    j = request.json or {}
    wg = CFG["wg"]
    if "name" in j:
        n = re.sub(r"[^A-Za-z0-9\-]", "", str(j["name"]).upper())[:15]
        if not n:
            return jsonify(error="name", message="اسم مجموعة العمل: حروف إنجليزية وأرقام (15 حرفاً)"), 400
        wg["name"] = n
    if "drives" in j:
        wg["drives"] = [{"share": d["share"], "letter": re.sub(r"[^A-Z]", "", str(d.get("letter", "Z")).upper())[:1] or "Z"} for d in j["drives"]][:8]
        if wg["drives"]:
            ensure_share_user()
    if "printers" in j:
        wg["printers"] = [str(p)[:40] for p in j["printers"]][:8]
    if "default_printer" in j:
        wg["default_printer"] = str(j["default_printer"])[:40]
    if "apps" in j:
        wg["apps"] = [{"name": re.sub(r'[\\/:*?"<>|]', "", str(a.get("name", "")))[:40], "path": str(a.get("path", ""))[:260], "args": str(a.get("args", ""))[:120]}
                      for a in j["apps"] if a.get("name") and a.get("path")][:12]
    if "odbc" in j:
        wg["odbc"] = [{"name": re.sub(r"[^\w\- ]", "", str(o.get("name", "")))[:32], "server": re.sub(r"[^\w.\\,\-]", "", str(o.get("server", "")))[:80],
                       "db": re.sub(r"[^\w]", "", str(o.get("db", "")))[:64]} for o in j["odbc"] if o.get("name") and o.get("server") and o.get("db")][:8]
    if "static" in j:
        wg["static"] = bool(j["static"])
    if j.get("new_token"):
        wg["token"] = secrets.token_urlsafe(12)
    save_json(CFG_FILE, CFG)
    return jsonify(ok=True, wg=wg_public())


@app.post("/api/workgroup/server")
@admin_required
def api_wg_server():
    return srv_call(lambda: (lambda r: (log(f"ضمّ السيرفر لمجموعة العمل {CFG['wg']['name']}"), jsonify(ok=True, result=r))[1])(SRV.set_workgroup(CFG["wg"]["name"])))


@app.post("/api/workgroup/check")
@admin_required
def api_wg_check():
    ips = [a.get("ip") for a in AGENTS.values() if a.get("ip")]
    from concurrent.futures import ThreadPoolExecutor
    if CFG.get("router_url") == "demo":
        for ip in ips:
            CHECKS[ip] = {"ip": ip, "online": not ip.endswith("131"), "ms": 3.2, "smb": True, "printer": False, "ports": {}, "t": time.time()}
    else:
        with ThreadPoolExecutor(16) as ex:
            for r in ex.map(lambda ip: SV.check_host(ip, (445, 3389)), ips):
                CHECKS[r["ip"]] = r
    return jsonify(ok=True)


@app.post("/api/workgroup/forget")
@admin_required
def api_wg_forget():
    AGENTS.pop(R.norm_mac((request.json or {}).get("mac", "")), None)
    save_json(AGENTS_FILE, AGENTS)
    return jsonify(ok=True)


@app.get("/join")
def join_page():
    return send_from_directory(WEB, "join.html")


@app.get("/api/agent/script")
def api_agent_script():
    t = request.args.get("t", "")
    wg = CFG["wg"]
    if not hmac.compare_digest(t, wg["token"]):
        abort(403)
    host = socket.gethostname()
    cfg = {"server": R.local_ip(), "serverName": host, "port": RUN["port"] or CFG["port"], "token": wg["token"], "workgroup": wg["name"],
           "user": wg["user"] if wg.get("pass_obf") else "", "pass": share_pass(), "drives": wg.get("drives", []),
           "printers": wg.get("printers", []), "defaultPrinter": wg.get("default_printer", ""), "static": bool(wg.get("static")),
           "apps": wg.get("apps", []), "odbc": wg.get("odbc", [])}
    data = build_join_bat(cfg)
    return Response(data, mimetype="application/octet-stream",
                    headers={"Content-Disposition": "attachment; filename=NetCenter-Join.bat"})


@app.post("/api/agent/report")
def api_agent_report():
    j = request.get_json(force=True, silent=True) or {}
    if not hmac.compare_digest(str(j.get("token", "")), CFG["wg"]["token"]):
        abort(403)
    mac = R.norm_mac(j.get("mac") or "") or ("HOST-" + str(j.get("host", "?")))
    j.pop("token", None)
    j["t"] = time.time()
    j["mac"] = mac
    j["from"] = request.remote_addr
    j["seen"] = time.time()
    done = set(j.pop("done", None) or [])
    if done and mac in CMDS:
        CMDS[mac] = [c for c in CMDS[mac] if c["id"] not in done]
        save_json(CMDS_FILE, CMDS)
    full = j.pop("full", True)
    prev = AGENTS.get(mac, {})
    if not full and prev.get("steps"):
        j["steps"] = prev["steps"] if not j.get("steps") else j["steps"]
    AGENTS[mac] = j
    save_json(AGENTS_FILE, AGENTS)
    meta = DEVMETA.setdefault(mac, {"first": time.time()})
    if j.get("host") and not meta.get("alias"):
        meta["host"] = j["host"]
    save_json(DEV_FILE, DEVMETA)
    if full or not prev:
        okc = sum(1 for s in j.get("steps", []) if s.get("ok"))
        log(f"تقرير من {j.get('host')} ({okc}/{len(j.get('steps', []))} ناجحة)")
    return jsonify(ok=True)


@app.get("/api/agent/plan")
def api_agent_plan():
    if not hmac.compare_digest(request.args.get("t", ""), CFG["wg"]["token"]) or not CFG["wg"].get("static"):
        abort(403)
    mac = R.norm_mac(request.args.get("mac", ""))
    ip = (CFG.get("ipplan_map") or {}).get(mac)
    if not ip:
        return jsonify({})
    dh = safe(lambda: S.router.dhcp(), None) or {}
    gw = dh.get("routerIp") or R.default_gateway() or ""
    mask = dh.get("mask") or "255.255.255.0"
    prefix = sum(bin(int(x)).count("1") for x in mask.split("."))
    return jsonify(ip=ip, prefix=prefix, gateway=gw, dns=[gw, "1.1.1.1"])


# ============================================================ IP plan (distribute addresses)
def kind_group(d):
    k = d.get("kind") or dev_kind(d.get("name") or "")
    if d.get("self") or d.get("mac") == "SELF":
        return "servers"
    return {"printer": "printers", "pc": "pcs"}.get(k)


@app.get("/api/ipplan")
@admin_required
@need_router
def api_ipplan():
    P = CFG["ipplan"]
    devs = S.router.devices()
    for d in devs:
        meta = DEVMETA.get(d["mac"], {})
        d["kind"] = meta.get("kind") or dev_kind(d.get("name") or meta.get("host", ""))
        d["alias"] = meta.get("alias", "")
    dh = safe(lambda: S.router.dhcp(), None) or {}
    start = P.get("start") or dh.get("start") or ".".join((R.local_ip().split(".")[:3])) + ".100"
    base = ".".join(start.split(".")[:3])
    s0 = int(start.split(".")[3])
    ranges = {"servers": (s0, s0 + P["servers"] - 1), "printers": (s0 + P["servers"], s0 + P["servers"] + P["printers"] - 1),
              "pcs": (s0 + P["servers"] + P["printers"], s0 + P["servers"] + P["printers"] + P["pcs"] - 1)}
    nxt = {k: v[0] for k, v in ranges.items()}
    plan = []
    me = R.local_ip()
    for d in sorted(devs, key=lambda x: [int(p) if p.isdigit() else 0 for p in (x.get("ip") or "0.0.0.0").split(".")]):
        g = "servers" if d.get("ip") == me else kind_group(d)
        if not g or not d.get("mac") or d["mac"] == "SELF":
            continue
        if d.get("static"):
            ip = d["static"]["ip"]
        else:
            if nxt[g] > ranges[g][1] or nxt[g] > 254:
                continue
            ip = f"{base}.{nxt[g]}"
            nxt[g] += 1
        plan.append({"mac": d["mac"], "name": d.get("alias") or d.get("name") or d["mac"], "kind": d["kind"], "group": g, "current": d.get("ip"),
                     "ip": ip, "reserved": bool(d.get("static"))})
    return jsonify(plan=plan, ranges={k: [f"{base}.{a}", f"{base}.{b}"] for k, (a, b) in ranges.items()}, settings=P, dhcp=dh,
                   canReserve=getattr(S.router, "caps", {}).get("static", False))


@app.post("/api/ipplan")
@admin_required
@need_router
def api_ipplan_apply():
    j = request.json or {}
    if "settings" in j:
        P = CFG["ipplan"]
        for k in ("servers", "printers", "pcs"):
            if k in j["settings"]:
                P[k] = max(0, min(100, int(j["settings"][k])))
        if "start" in j["settings"]:
            st = str(j["settings"]["start"]).strip()
            P["start"] = st if re.match(r"^(\d{1,3}\.){3}\d{1,3}$", st) or not st else P.get("start", "")
        save_json(CFG_FILE, CFG)
        return jsonify(ok=True)
    pairs = [(x["mac"], x["ip"]) for x in j.get("plan", []) if x.get("mac") and re.match(r"^(\d{1,3}\.){3}\d{1,3}$", x.get("ip", ""))]
    CFG["ipplan_map"] = {R.norm_mac(m): ip for m, ip in pairs}
    save_json(CFG_FILE, CFG)
    applied = False
    if getattr(S.router, "caps", {}).get("static"):
        S.router.set_static_bulk(pairs)
        applied = True
    log(f"توزيع IP على {len(pairs)} جهاز" + (" (حُجزت في الراوتر)" if applied else " (للأجهزة المربوطة بملف الربط)"))
    return jsonify(ok=True, reserved=applied, count=len(pairs))


# ============================================================ fleet: persistent agents · IP manager · printers hub · quick shares
CFG.setdefault("ipmap", {})                      # mac → {ip, name, router, device}
CFG["wg"].setdefault("printer_map", {})          # printer share → "all" | [macs]
CMDS_FILE = DATA / "commands.json"
CMDS = load_json(CMDS_FILE, {})                  # mac → [{id, type, ...}]
if CFG.get("ipplan_map") and not CFG["ipmap"]:
    CFG["ipmap"] = {m: {"ip": ip, "name": "", "router": True, "device": bool(CFG["wg"].get("static"))} for m, ip in CFG["ipplan_map"].items()}
IPRX = re.compile(r"^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$")
BS = "\\"


def ip_ok(ip) -> bool:
    m = IPRX.match(str(ip or ""))
    return bool(m) and all(0 <= int(x) <= 255 for x in m.groups())


def ip_int(ip) -> int:
    a = [int(x) for x in ip.split(".")]
    return (a[0] << 24) | (a[1] << 16) | (a[2] << 8) | a[3]


def net_info():
    dh = (safe(lambda: S.router.dhcp(), None) if S.router is not None else None) or {}
    gw = dh.get("routerIp") or R.default_gateway() or ""
    mask = dh.get("mask") if ip_ok(dh.get("mask")) else "255.255.255.0"
    prefix = sum(bin(int(x)).count("1") for x in mask.split("."))
    return gw, mask, prefix, dh


def agent_online(a) -> bool:
    return time.time() - float(a.get("seen") or a.get("t") or 0) < 330


def desired_for(mac: str) -> dict:
    wg = CFG["wg"]
    host, sip = socket.gethostname(), R.local_ip()
    pm = wg.get("printer_map", {})
    printers = [BS * 2 + host + BS + sh for sh in wg.get("printers", []) if pm.get(sh, "all") == "all" or mac in (pm.get(sh) or [])]
    ip = None
    e = CFG["ipmap"].get(mac)
    if e and e.get("device"):
        gw, mask, prefix, _ = net_info()
        ip = {"mode": "static", "ip": e["ip"], "prefix": prefix, "gateway": gw, "dns": [gw, "1.1.1.1"]} if e.get("ip") else {"mode": "dhcp"}
    apps = [{"name": a["name"], "unc": a["path"] if a["path"].startswith(BS * 2) else BS * 2 + host + BS + a["path"].lstrip(BS), "args": a.get("args", "")}
            for a in wg.get("apps", [])]
    d = {"workgroup": wg["name"], "ip": ip, "printers": printers, "apps": apps, "odbc": wg.get("odbc", [])}
    d["hash"] = hashlib.sha1(json.dumps(d, sort_keys=True, ensure_ascii=False).encode()).hexdigest()[:16]
    d["commands"] = CMDS.get(mac, [])
    d["server"] = sip
    return d


def agent_auth():
    if not hmac.compare_digest(request.args.get("t", ""), CFG["wg"]["token"]):
        abort(403)
    return R.norm_mac(request.args.get("mac", "")) or ("HOST-" + re.sub(r"[^\w\-]", "", request.args.get("host", "?"))[:20])


@app.get("/api/agent/desired")
def api_agent_desired():
    mac = agent_auth()
    a = AGENTS.setdefault(mac, {"mac": mac, "host": request.args.get("host", ""), "t": time.time()})
    a["seen"] = time.time()
    a["from"] = request.remote_addr
    return jsonify(desired_for(mac))


@app.get("/api/agent/user")
def api_agent_user():
    mac = agent_auth()
    wg = CFG["wg"]
    host, sip = socket.gethostname(), R.local_ip()
    drives = [{"letter": d["letter"], "unc": BS * 2 + host + BS + d["share"], "unc2": BS * 2 + sip + BS + d["share"], "label": d.get("label") or d["share"]}
              for d in wg.get("drives", []) if d.get("targets", "all") == "all" or mac in (d.get("targets") or [])]
    dp = wg.get("default_printer", "")
    pm = wg.get("printer_map", {})
    if dp and not (pm.get(dp, "all") == "all" or mac in (pm.get(dp) or [])):
        dp = ""
    return jsonify(drives=drives, user=wg["user"] if wg.get("pass_obf") and drives else "", **{"pass": share_pass() if drives else ""},
                   server=sip, serverName=host, default=dp)


def queue_cmd(macs, typ, **kw):
    for m in macs:
        CMDS.setdefault(m, []).append({"id": secrets.token_hex(4), "type": typ, **kw})
        CMDS[m] = CMDS[m][-10:]
    save_json(CMDS_FILE, CMDS)


def demo_agents():
    if CFG.get("router_url") != "demo" or AGENTS:
        return
    now = time.time()
    for i, (mac, host, ip, wgn, rs) in enumerate([("1A:2B:3C:4D:5E:01", "LAB-PC-01", "192.168.8.101", "SCHOOL", False),
                                                  ("1A:2B:3C:4D:5E:02", "LAB-PC-02", "192.168.8.102", "SCHOOL", False),
                                                  ("1A:2B:3C:4D:5E:03", "ADMIN-PC", "192.168.8.120", "WORKGROUP", True),
                                                  ("1A:2B:3C:4D:5E:04", "LIBRARY-PC", "192.168.8.131", "SCHOOL", False)]):
        AGENTS[mac] = {"mac": mac, "host": host, "ip": ip, "workgroup": wgn, "restart": rs, "os": "Windows 11 Pro", "model": "Dell OptiPlex 7090",
                       "user": "SCHOOL\\teacher" if i != 3 else "", "agent": "7.0", "t": now - 60 * i, "seen": now - (900 if i == 3 else 40 * i),
                       "printers": [{"name": "HP LaserJet 404 (المكتبة)", "type": "Connection", "status": "Normal"}] if i < 2 else [],
                       "applied": "", "steps": [{"name": "مجموعة العمل", "ok": wgn == "SCHOOL", "msg": "عضو في " + wgn}],
                       "checks": {"router": True, "server": True, "internet": True}, "dhcp": i != 0}


@app.get("/api/fleet")
@admin_required
def api_fleet():
    demo_agents()
    out = []
    for a in sorted(AGENTS.values(), key=lambda x: (x.get("host") or "").lower()):
        d = desired_for(a["mac"])
        e = CFG["ipmap"].get(a["mac"], {})
        out.append({k: a.get(k) for k in ("mac", "host", "ip", "workgroup", "restart", "os", "model", "user", "agent", "steps", "printers", "dhcp", "uptime", "ram")}
                   | {"online": agent_online(a), "seen": a.get("seen") or a.get("t"), "synced": a.get("applied") == d["hash"] or (CFG.get("router_url") == "demo" and a.get("workgroup") == CFG["wg"]["name"]),
                      "wg_ok": (a.get("workgroup") or "").upper() == CFG["wg"]["name"], "legacy": not a.get("agent"),
                      "want_ip": e.get("ip") if e.get("device") else None, "pending_cmds": len(CMDS.get(a["mac"], []))})
    try:
        si = SRV.info()
    except Exception:
        si = {}
    return jsonify(wg=wg_public(), agents=out, server=si, total=len(out), online=sum(1 for x in out if x["online"]),
                   wg_ok=sum(1 for x in out if x["wg_ok"]), restart=sum(1 for x in out if x["restart"]))


@app.post("/api/fleet/cmd")
@admin_required
def api_fleet_cmd():
    j = request.json or {}
    typ = j.get("type")
    if typ not in ("restart", "shutdown", "cancel", "rename", "desc", "flushdns", "apply", "uninstall", "repair"):
        return jsonify(error="type"), 400
    macs = list(AGENTS) if j.get("macs") == "all" else [R.norm_mac(m) or m for m in j.get("macs", []) if (R.norm_mac(m) or m) in AGENTS]
    if typ == "restart" and j.get("macs") == "all-pending":
        macs = [m for m, a in AGENTS.items() if a.get("restart")]
    kw = {}
    if typ == "rename":
        n = re.sub(r"[^A-Za-z0-9\-]", "", str(j.get("name", "")).upper())[:15]
        if not n or len(macs) != 1:
            return jsonify(error="name", message="اسم الجهاز: حروف إنجليزية وأرقام و - (15 حرفاً)"), 400
        kw["name"] = n
    if typ == "desc":
        kw["text"] = str(j.get("text", ""))[:60]
    if not macs:
        return jsonify(error="none", message="لا توجد أجهزة"), 400
    queue_cmd(macs, typ, **kw)
    if CFG.get("router_url") == "demo":
        for m in macs:
            if typ == "restart":
                AGENTS[m]["restart"] = False
                AGENTS[m]["workgroup"] = CFG["wg"]["name"]
            if typ == "rename":
                AGENTS[m]["host"] = kw["name"]
        CMDS.clear()
    L = {"restart": "إعادة تشغيل", "shutdown": "إيقاف تشغيل", "cancel": "إلغاء الإيقاف", "rename": "تغيير اسم", "desc": "وصف", "flushdns": "تحديث الشبكة",
         "apply": "إعادة تطبيق الإعدادات", "uninstall": "إزالة العميل", "repair": "إصلاح الشبكة"}[typ]
    log(f"أمر {L} → {len(macs)} جهاز")
    return jsonify(ok=True, count=len(macs))


# ---------------------------------------------------------------- IP manager
@app.get("/api/ipmap")
@admin_required
@need_router
def api_ipmap():
    demo_agents()
    gw, mask, prefix, dh = net_info()
    devs = {d["mac"]: d for d in (S.devcache or refresh_devices()) if d.get("mac") and d["mac"] != "SELF"}
    rows = {}
    for mac, d in devs.items():
        meta = DEVMETA.get(mac, {})
        rows[mac] = {"mac": mac, "name": meta.get("alias") or d.get("name") or meta.get("host") or "", "kind": meta.get("kind") or dev_kind(d.get("name") or ""),
                     "vendor": d.get("vendor") or SV.vendor(mac), "ip": d.get("ip") or "", "active": bool(d.get("active")),
                     "reserved": (d.get("static") or {}).get("ip"), "agent": mac in AGENTS}
    for mac, a in AGENTS.items():
        r = rows.setdefault(mac, {"mac": mac, "name": a.get("host", ""), "kind": "pc", "vendor": SV.vendor(mac), "ip": a.get("ip", ""), "active": agent_online(a), "reserved": None})
        r["agent"], r["host"], r["agent_online"], r["dhcp"] = True, a.get("host"), agent_online(a), a.get("dhcp")
        r["kind"] = "pc"
    for mac, e in CFG["ipmap"].items():
        r = rows.setdefault(mac, {"mac": mac, "name": e.get("name", ""), "kind": "other", "vendor": SV.vendor(mac), "ip": "", "active": False, "reserved": None, "agent": False})
        r.update(want=e.get("ip", ""), via_router=e.get("router", False), via_device=e.get("device", False))
        if not r.get("name"):
            r["name"] = e.get("name", "")
    # conflicts
    want_count: dict = {}
    for r in rows.values():
        if r.get("want"):
            want_count[r["want"]] = want_count.get(r["want"], 0) + 1
    cur = {r["ip"]: r["mac"] for r in rows.values() if r.get("ip") and r.get("active")}
    for r in rows.values():
        w = r.get("want")
        if not w:
            continue
        p = []
        if want_count.get(w, 0) > 1:
            p.append("مكرر لجهاز آخر")
        if cur.get(w) and cur[w] != r["mac"]:
            p.append("مستخدم الآن من جهاز آخر")
        if gw and w == gw:
            p.append("عنوان الراوتر")
        if gw and ip_ok(gw) and (ip_int(w) >> (32 - prefix)) != (ip_int(gw) >> (32 - prefix)):
            p.append("خارج شبكة الراوتر")
        r["problems"] = p
    order = lambda r: ip_int(r.get("want") or r.get("ip") or "255.255.255.255") if ip_ok(r.get("want") or r.get("ip")) else 1 << 33
    return jsonify(rows=sorted(rows.values(), key=order), gateway=gw, mask=mask, prefix=prefix, dhcp=dh,
                   canReserve=bool(getattr(S.router, "caps", {}).get("static")), server=R.local_ip())


@app.post("/api/ipmap")
@admin_required
@need_router
def api_ipmap_set():
    j = request.json or {}
    items = j.get("items") or []
    gw, mask, prefix, _ = net_info()
    can = bool(getattr(S.router, "caps", {}).get("static"))
    bad = []
    pairs, n = [], 0
    for it in items[:300]:
        mac = R.norm_mac(it.get("mac", ""))
        if not mac:
            bad.append(f"MAC غير صحيح: {it.get('mac')}")
            continue
        ip = str(it.get("ip") or "").strip()
        if not ip:
            old = CFG["ipmap"].pop(mac, None)
            if old and old.get("router") and can:
                pairs.append((mac, None))
            n += 1
            continue
        if not ip_ok(ip) or ip == gw or ip.endswith(".0") or ip.endswith(".255"):
            bad.append(f"{ip}: عنوان غير صالح")
            continue
        e = {"ip": ip, "name": str(it.get("name") or "")[:40], "router": bool(it.get("router", can)) and can, "device": bool(it.get("device", mac in AGENTS))}
        CFG["ipmap"][mac] = e
        if e["router"]:
            pairs.append((mac, ip))
        n += 1
    save_json(CFG_FILE, CFG)
    err = ""
    if pairs:
        try:
            for m, ip in pairs:
                S.router.set_static(m, ip)
        except Exception as ex:
            err = str(ex)
    S.devcache_t = 0
    log(f"عناوين IP يدوية: {n} جهاز" + (f" · حجز في الراوتر {len(pairs)}" if pairs else ""))
    return jsonify(ok=not bad, saved=n, problems=bad, router_error=err)


# ---------------------------------------------------------------- printers hub
S.found_printers = []


@app.get("/api/printers/hub")
@admin_required
def api_printers_hub():
    demo_agents()
    wg = CFG["wg"]
    try:
        srv = SRV.printers()
    except Exception as e:
        srv = []
    return jsonify(server=srv, shared=wg.get("printers", []), map=wg.get("printer_map", {}), default=wg.get("default_printer", ""),
                   found=S.found_printers, agents=[{"mac": m, "host": a.get("host"), "online": agent_online(a)} for m, a in AGENTS.items()],
                   host=socket.gethostname())


@app.post("/api/printers/discover")
@admin_required
def api_printers_discover():
    if CFG.get("router_url") == "demo":
        S.found_printers = [{"ip": "192.168.8.50", "mac": "3C:2A:F4:11:22:50", "vendor": "HP", "ports": [9100, 631, 80], "name": "HP LaserJet Pro M404"},
                            {"ip": "192.168.8.51", "mac": "00:26:73:44:55:51", "vendor": "Ricoh", "ports": [9100, 515], "name": "Ricoh MP 2014"},
                            {"ip": "192.168.8.52", "mac": "F4:81:39:66:77:52", "vendor": "Canon", "ports": [631, 80], "name": "Canon G3010"}]
        return jsonify(found=S.found_printers)
    from concurrent.futures import ThreadPoolExecutor
    cands = {}
    for d in (S.devcache or []):
        if d.get("ip"):
            cands[d["ip"]] = d
    for d in S.lanscan.values():
        if d.get("ip"):
            cands.setdefault(d["ip"], d)
    me = R.local_ip()
    base = ".".join(me.split(".")[:3])
    ips = set(cands) | {f"{base}.{i}" for i in range(1, 255)}
    ips.discard(me)

    def probe(ip):
        ports = [p for p in (9100, 631, 515) if SV.tcp_open(ip, p, 0.35)]
        return ip, ports
    found = []
    with ThreadPoolExecutor(96) as ex:
        for ip, ports in ex.map(probe, sorted(ips)):
            if ports:
                d = cands.get(ip, {})
                mac = d.get("mac", "")
                found.append({"ip": ip, "mac": mac, "vendor": SV.vendor(mac) if mac else "", "ports": ports,
                              "name": DEVMETA.get(mac, {}).get("alias") or d.get("name") or ""})
    S.found_printers = found
    log(f"اكتشاف الطابعات: {len(found)}")
    return jsonify(found=found)


def _targets(v):
    if v in (None, "all"):
        return "all"
    return [R.norm_mac(m) or m for m in v if m][:300]


@app.post("/api/printers/install")
@admin_required
def api_printers_install():
    """خطوة واحدة: إضافة طابعة شبكة للسيرفر ← مشاركتها ← توصيلها بالأجهزة المحددة."""
    j = request.json or {}
    ip = str(j.get("ip") or "").strip()
    name = re.sub(r'[\\/:*?"<>|,]', "", str(j.get("name") or "").strip())[:40] or f"Printer {ip}"
    share = re.sub(r"[^\w\-]", "", str(j.get("share") or name.replace(" ", "-")))[:30] or "Printer"

    def go():
        wg = CFG["wg"]
        names = {p.get("name") for p in SRV.printers()}
        drv = ""
        if ip:
            if not ip_ok(ip):
                return jsonify(error="ip", message="عنوان IP غير صحيح"), 400
            hint = str(j.get("vendor") or "").split(" ")[0][:20] if j.get("vendor") else ""
            drv = SRV.printer_add_ip(ip, name, hint)
        elif name not in names:
            return jsonify(error="name", message="اختر طابعة"), 400
        SRV.printer_share(name, share, True)
        if share not in wg["printers"]:
            wg["printers"].append(share)
        wg["printer_map"][share] = _targets(j.get("targets"))
        if j.get("default") or not wg.get("default_printer"):
            wg["default_printer"] = share
        save_json(CFG_FILE, CFG)
        t = wg["printer_map"][share]
        log(f"طابعة {name} ← مشتركة باسم {share} ← " + ("كل الأجهزة" if t == "all" else f"{len(t)} جهاز"))
        return jsonify(ok=True, share=share, driver=drv)
    return srv_call(go)


@app.post("/api/printers/assign")
@admin_required
def api_printers_assign():
    j = request.json or {}
    wg = CFG["wg"]
    sh = str(j.get("share") or "")
    if j.get("remove"):
        wg["printers"] = [p for p in wg["printers"] if p != sh]
        wg["printer_map"].pop(sh, None)
        if wg.get("default_printer") == sh:
            wg["default_printer"] = wg["printers"][0] if wg["printers"] else ""
        log("إيقاف توزيع الطابعة " + sh)
    else:
        if sh not in wg["printers"]:
            return jsonify(error="share", message="الطابعة غير مشتركة"), 400
        if "targets" in j:
            wg["printer_map"][sh] = _targets(j.get("targets"))
        if j.get("default"):
            wg["default_printer"] = sh
    save_json(CFG_FILE, CFG)
    return jsonify(ok=True)


# ---------------------------------------------------------------- quick shares (create + map to every PC in one step)
@app.post("/api/shares/quick")
@admin_required
def api_shares_quick():
    j = request.json or {}
    name = (j.get("name") or "").strip()
    if not SV.NAME_RX.match(name):
        return jsonify(error="name", message="اسم المجلد المشترك: حروف وأرقام ومسافات (40 حرفاً)"), 400
    path = (j.get("path") or "").strip() or str(Path(CFG["share_dir"]).parent / name)
    letter = re.sub(r"[^D-Z]", "", str(j.get("letter") or "").upper())[:1]

    def go():
        ensure_share_user()
        unc = SRV.share_create(name, path, "read" if j.get("access") == "read" else "full", CFG["wg"]["user"])
        wg = CFG["wg"]
        if letter:
            wg["drives"] = [d for d in wg["drives"] if d["letter"] != letter and d["share"] != name]
            wg["drives"].append({"share": name, "letter": letter, "label": str(j.get("label") or name)[:30], "targets": _targets(j.get("targets"))})
        save_json(CFG_FILE, CFG)
        log(f"مجلد مشترك {unc}" + (f" ← القرص {letter}: على الأجهزة" if letter else ""))
        return jsonify(ok=True, unc=unc)
    return srv_call(go)


@app.post("/api/shares/map")
@admin_required
def api_shares_map():
    j = request.json or {}
    wg = CFG["wg"]
    name = str(j.get("share") or "")
    letter = re.sub(r"[^D-Z]", "", str(j.get("letter") or "").upper())[:1]
    wg["drives"] = [d for d in wg["drives"] if d["share"] != name and (not letter or d["letter"] != letter)]
    if letter:
        ensure_share_user()
        wg["drives"].append({"share": name, "letter": letter, "label": str(j.get("label") or name)[:30], "targets": _targets(j.get("targets"))})
    save_json(CFG_FILE, CFG)
    log(f"القرص {letter or '—'}: ← {name}")
    return jsonify(ok=True)


# ============================================================ free VPN (VPN Gate — University of Tsukuba public relay servers)
VPNGATE_URL = "http://www.vpngate.net/api/iphone/"
S.vpngate = {"t": 0, "servers": [], "err": ""}
CFG.setdefault("vpn_fav", ["SA", "EG", "IS", "TH"])  # الدول المفضلة تظهر أولاً دائماً
S.vpn_state = load_json(DATA / "vpn.json", {"target": "", "country": "", "host": "", "ip": ""})
AR_COUNTRY = {"JP": "اليابان", "KR": "كوريا الجنوبية", "US": "أمريكا", "TH": "تايلاند", "VN": "فيتنام", "RU": "روسيا", "DE": "ألمانيا", "GB": "بريطانيا",
              "FR": "فرنسا", "NL": "هولندا", "CA": "كندا", "SG": "سنغافورة", "ID": "إندونيسيا", "IN": "الهند", "TW": "تايوان", "HK": "هونغ كونغ",
              "UA": "أوكرانيا", "PL": "بولندا", "RO": "رومانيا", "TR": "تركيا", "AE": "الإمارات", "SA": "السعودية", "EG": "مصر", "BR": "البرازيل",
              "AU": "أستراليا", "IS": "آيسلندا", "BG": "بلغاريا", "HR": "كرواتيا", "LV": "لاتفيا", "MD": "مولدوفا", "BR": "البرازيل", "JO": "الأردن", "KW": "الكويت", "QA": "قطر", "BH": "البحرين", "OM": "عُمان", "MA": "المغرب", "ES": "إسبانيا", "IT": "إيطاليا", "SE": "السويد", "CH": "سويسرا", "CN": "الصين", "PH": "الفلبين", "MY": "ماليزيا",
              "KZ": "كازاخستان", "MX": "المكسيك", "AR": "الأرجنتين", "CL": "تشيلي", "FI": "فنلندا", "NO": "النرويج", "AT": "النمسا", "CZ": "التشيك"}


def vpngate_demo():
    rows = []
    for i, (cc, name, ping, mbps, ses) in enumerate([("JP", "Japan", 128, 412, 31), ("JP", "Japan", 140, 96, 12), ("KR", "Korea Republic of", 110, 286, 44),
                                                     ("US", "United States", 210, 155, 9), ("DE", "Germany", 95, 88, 5), ("TH", "Thailand", 120, 64, 18),
                                                     ("GB", "United Kingdom", 104, 120, 3), ("SG", "Singapore", 88, 205, 22), ("NL", "Netherlands", 99, 140, 7),
                                                     ("CA", "Canada", 230, 72, 2), ("TR", "Turkey", 70, 45, 4), ("FR", "France", 101, 60, 2), ("EG", "Egypt", 45, 30, 3), ("IS", "Iceland", 140, 55, 1)]):
        rows.append({"host": f"public-vpn-{100 + i}", "ip": f"219.100.37.{40 + i}", "score": 900000 - i * 40000, "ping": ping, "mbps": mbps, "cc": cc,
                     "country": name, "sessions": ses, "uptime_h": 30 + i * 11, "log": "2weeks", "ovpn": True})
    return rows


def vpngate_fetch(force=False):
    if not force and S.vpngate["servers"] and time.time() - S.vpngate["t"] < 900:
        return S.vpngate
    if CFG.get("router_url") == "demo":
        S.vpngate.update(t=time.time(), servers=vpngate_demo(), err="", ovpn={})
        return S.vpngate
    import csv
    import io
    import urllib.request
    try:
        req = urllib.request.Request(VPNGATE_URL, headers={"User-Agent": "NetCenter/" + VERSION})
        raw = urllib.request.urlopen(req, timeout=25).read().decode("utf-8", "ignore")
    except Exception as e:
        S.vpngate["err"] = "تعذّر تحميل قائمة خوادم VPN Gate: " + str(e)[:120]
        return S.vpngate
    lines = [l for l in raw.splitlines() if l and not l.startswith("*")]
    if lines and lines[0].startswith("#"):
        lines[0] = lines[0][1:]
    out, ovpn = [], {}
    for r in csv.DictReader(io.StringIO("\n".join(lines))):
        try:
            ip = r.get("IP") or ""
            if not ip_ok(ip):
                continue
            N = lambda v: int(v) if str(v or "").strip().isdigit() else 0
            out.append({"host": r.get("HostName") or "", "ip": ip, "score": N(r.get("Score")), "ping": N(r.get("Ping")) or None,
                        "mbps": round(N(r.get("Speed")) / 1e6, 1), "cc": (r.get("CountryShort") or "").upper(), "country": r.get("CountryLong") or "",
                        "sessions": N(r.get("NumVpnSessions")), "uptime_h": round(N(r.get("Uptime")) / 3.6e6), "log": r.get("LogType") or "",
                        "ovpn": bool(r.get("OpenVPN_ConfigData_Base64"))})
            if r.get("OpenVPN_ConfigData_Base64"):
                ovpn[ip] = r["OpenVPN_ConfigData_Base64"]
        except (ValueError, TypeError):
            continue
    S.vpngate.update(t=time.time(), servers=out, err="" if out else "القائمة فارغة — حاول لاحقاً", ovpn=ovpn)
    return S.vpngate


@app.get("/api/vpn")
@admin_required
def api_vpn():
    g = vpngate_fetch(request.args.get("refresh") == "1")
    by = {}
    for sv in g["servers"]:
        by.setdefault(sv["cc"], []).append(sv)
    countries = []
    for cc, L in by.items():
        # الأفضل: سرعة عالية، زمن استجابة قليل، جلسات أقل
        L.sort(key=lambda x: (-(x["mbps"] or 0) / (1 + (x["ping"] or 300) / 100) / (1 + x["sessions"] / 50)))
        countries.append({"cc": cc, "name": AR_COUNTRY.get(cc, L[0]["country"]), "en": L[0]["country"], "count": len(L),
                          "best": L[0], "servers": L[:6]})
    countries.sort(key=lambda c: -(c["best"]["mbps"] or 0))
    fav = [str(c).upper() for c in CFG.get("vpn_fav", [])]
    have = {c["cc"] for c in countries}
    favorites = [next(c for c in countries if c["cc"] == cc) if cc in have else
                 {"cc": cc, "name": AR_COUNTRY.get(cc, cc), "en": cc, "count": 0, "best": None, "servers": [], "unavailable": True} for cc in fav]
    countries = [c for c in countries if c["cc"] not in fav]
    pc = {}
    try:
        pc = SRV.vpn_status()
    except Exception:
        pass
    rt = None
    if S.router is not None and getattr(S.router, "caps", {}).get("vpn"):
        rt = safe(lambda: S.router.vpn_get(), None)
    return jsonify(countries=countries, favorites=favorites, err=g.get("err", ""), updated=g["t"], state=S.vpn_state, pc=pc, router=rt,
                   routerCan=bool(getattr(S.router, "caps", {}).get("vpn")), windows=SV.IS_WIN or CFG.get("router_url") == "demo")


@app.post("/api/vpn")
@admin_required
def api_vpn_do():
    j = request.json or {}
    act, target = j.get("action"), j.get("target")
    ip = str(j.get("ip") or "")
    if act == "connect" and not ip_ok(ip):
        return jsonify(error="ip", message="اختر خادماً"), 400

    def done(msg):
        if act == "connect":
            S.vpn_state = {"target": target, "country": str(j.get("country") or "")[:40], "host": str(j.get("host") or "")[:60], "ip": ip, "t": time.time()}
        else:
            S.vpn_state = {"target": "", "country": "", "host": "", "ip": ""}
        save_json(DATA / "vpn.json", S.vpn_state)
        log(msg)
        return jsonify(ok=True, state=S.vpn_state)
    if target == "pc":
        if act == "connect":
            def pc_connect():
                errs = []
                prof = None
                try:
                    prof = vpn_profile(ip) if CFG.get("router_url") != "demo" else ""
                except Exception as e:
                    errs.append(str(e))
                if prof is not None:
                    try:
                        SRV.vpn_connect_ovpn(ip, prof)
                        return done(f"VPN (OpenVPN) على هذا الكمبيوتر ← {j.get('country')} ({ip})")
                    except Exception as e:
                        errs.append("OpenVPN: " + str(e))
                try:
                    SRV.vpn_connect(ip)
                    return done(f"VPN (L2TP) على هذا الكمبيوتر ← {j.get('country')} ({ip})")
                except Exception as e:
                    errs.append("L2TP: " + str(e))
                raise RuntimeError(" · ".join(errs)[:300])
            return srv_call(pc_connect)
        return srv_call(lambda: (SRV.vpn_disconnect(), done("فصل VPN عن هذا الكمبيوتر"))[1])
    if target == "router":
        if S.router is None or not getattr(S.router, "caps", {}).get("vpn"):
            return jsonify(error="unsupported", message="هذا الراوتر لا يدعم الإعداد التلقائي"), 400
        try:
            r = S.router.vpn_set(ip, "vpn", "vpn", act == "connect")
        except Exception as e:
            return jsonify(error="router", message="رفض الراوتر الإعداد: " + str(e)[:160] + " — استخدم «هذا الكمبيوتر» أو «الجوال»"), 400
        return done((f"VPN على الراوتر ← {j.get('country')} ({ip})" if act == "connect" else "إيقاف VPN على الراوتر") + f" [{', '.join(r.get('sent', []))}]")
    return jsonify(error="target"), 400


def vpn_patch(cfg: str) -> str:
    """يجعل ملف VPN Gate متوافقاً مع OpenVPN الحديث (OpenVPN Connect على الجوال و2.6 على ويندوز)."""
    cfg = cfg.replace("\r\n", "\n")
    cfg = re.sub(r"(?m)^\s*(data-ciphers|data-ciphers-fallback|ncp-ciphers)\b.*$\n?", "", cfg)
    m = re.search(r"(?m)^\s*cipher\s+(\S+)", cfg)
    c = m.group(1) if m else "AES-128-CBC"
    head = f"data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305:{c}\ndata-ciphers-fallback {c}\n"
    return re.sub(r"(?m)^(client\s*)$", "\\1\n" + head.replace("\\", "\\\\"), cfg, count=1) if re.search(r"(?m)^client\s*$", cfg) else head + cfg


def vpn_profile(ip):
    g = vpngate_fetch()
    b64 = (g.get("ovpn") or {}).get(ip)
    if not b64:
        raise RuntimeError("لا يوجد ملف OpenVPN لهذا الخادم — حدّث القائمة")
    return base64.b64decode(b64).decode("utf-8", "ignore")


@app.post("/api/vpn/fav")
@admin_required
def api_vpn_fav():
    L = [re.sub(r"[^A-Z]", "", str(c).upper())[:2] for c in (request.json or {}).get("list", [])]
    CFG["vpn_fav"] = [c for c in dict.fromkeys(L) if len(c) == 2][:12]
    save_json(CFG_FILE, CFG)
    return jsonify(ok=True, fav=CFG["vpn_fav"])


def vpn_watch():
    """كل 15 دقيقة: ينبّه بزر اتصال مباشر عندما يظهر خادم في دولة مفضلة، ويزيل التنبيه عند اختفائه."""
    while True:
        time.sleep(900)
        try:
            g = vpngate_fetch(force=True)
            by = {}
            for sv in g["servers"]:
                by.setdefault(sv["cc"], []).append(sv)
            for cc in CFG.get("vpn_fav", []):
                L = by.get(cc) or []
                if L:
                    L.sort(key=lambda x: -(x["mbps"] or 0))
                    b = L[0]
                    raise_alert("vpn_" + cc, "g", f"خادم VPN مجاني متاح في {AR_COUNTRY.get(cc, cc)} ({b['ip']} — {b['mbps']:g} ميجابت)",
                                fix="vpn", ip=b["ip"], cc=cc)
                else:
                    clear_alert("vpn_" + cc)
        except Exception:
            pass


threading.Thread(target=vpn_watch, daemon=True).start()


@app.get("/api/vpn/ovpn")
@admin_required
def api_vpn_ovpn():
    ip = request.args.get("ip", "")
    g = vpngate_fetch()
    b64 = (g.get("ovpn") or {}).get(ip)
    if CFG.get("router_url") == "demo" and not b64:
        b64 = base64.b64encode(f"# VPN Gate demo profile\nclient\ndev tun\nproto tcp\nremote {ip} 443\n".encode()).decode()
    if not b64:
        abort(404)
    body = vpn_patch(base64.b64decode(b64).decode("utf-8", "ignore")).encode("utf-8")
    cc = re.sub(r"[^A-Za-z]", "", request.args.get("cc", "VPN"))[:3] or "VPN"
    return Response(body, mimetype="application/x-openvpn-profile",
                    headers={"Content-Disposition": f'attachment; filename="NetCenter-{cc}-{ip.replace(".", "-")}.ovpn"'})


# ============================================================ app install per device
@app.get("/api/launcher/<kind>")
def api_launcher(kind):
    url = f"http://{R.local_ip()}:{RUN['port'] or CFG['port']}/"
    if kind == "windows":
        body = ("@echo off\r\nset U=" + url + "\r\n"
                "where msedge >nul 2>&1 && (start \"\" msedge --app=%U% & exit /b)\r\n"
                "if exist \"%ProgramFiles(x86)%\\Microsoft\\Edge\\Application\\msedge.exe\" (start \"\" \"%ProgramFiles(x86)%\\Microsoft\\Edge\\Application\\msedge.exe\" --app=%U% & exit /b)\r\n"
                "if exist \"%ProgramFiles%\\Google\\Chrome\\Application\\chrome.exe\" (start \"\" \"%ProgramFiles%\\Google\\Chrome\\Application\\chrome.exe\" --app=%U% & exit /b)\r\n"
                "start \"\" %U%\r\n")
        return Response(body, mimetype="application/octet-stream", headers={"Content-Disposition": "attachment; filename=NetCenter.bat"})
    if kind == "mac":
        body = "#!/bin/bash\nU='" + url + "'\nopen -na 'Google Chrome' --args --app=\"$U\" 2>/dev/null || open -na 'Microsoft Edge' --args --app=\"$U\" 2>/dev/null || open \"$U\"\n"
        return Response(body, mimetype="application/octet-stream", headers={"Content-Disposition": "attachment; filename=NetCenter.command"})
    abort(404)


@app.get("/sw.js")
def sw():
    return send_from_directory(WEB, "sw.js", mimetype="application/javascript")


@app.get("/router-tool")
def router_tool():
    return send_from_directory(WEB, "router-tool.html")


# ============================================================ speed limits + device schedules + repair + health
def _cap(name):
    return getattr(S.router, "caps", {}).get(name)


@app.post("/api/devices/limit")
@admin_required
@need_router
def api_limit():
    j = request.json or {}
    if not _cap("limits"):
        return jsonify(error="unsupported", message="حدود السرعة متاحة في راوترات MikroTik"), 400
    try:
        down = float(j.get("down") or 0)
        up = float(j.get("up") or 0)
    except ValueError:
        return jsonify(error="num", message="اكتب أرقاماً"), 400
    S.router.set_limit(j.get("ip", ""), j["mac"], down, up)
    log(f"حد سرعة {j.get('name') or j['mac']}: " + (f"تنزيل {down:g} / رفع {up:g} ميجابت" if (down or up) else "بلا حد"))
    S.devcache_t = 0
    return jsonify(ok=True)


@app.get("/api/usage")
@admin_required
def api_usage():
    try:
        days = max(1, min(31, int(request.args.get("days") or 7)))
    except ValueError:
        days = 7
    keys = sorted(USAGE)[-days:]
    names = _sched_names()
    per_device = bool(S.router is not None and hasattr(S.router, "usage_snapshot"))
    out = []
    for k in keys:
        day = USAGE[k]
        out.append({"date": k, "total": sum(day.values()),
                    "devices": {m: b for m, b in day.items() if m != "_total"}})
    return jsonify(days=out, per_device=per_device,
                   names={m: names.get(m, m) for k in keys for m in USAGE[k] if m != "_total"})


# ============================================================ 7.3 APIs: وضع الاختبارات + الطابور الذكي
@app.get("/api/exam")
@admin_required
def api_exam_get():
    ex = SCHED["exam"]
    names = _sched_names()
    return jsonify(on=bool(ex.get("on")),
                   exempt=[{"mac": m, "name": names.get(m, m)} for m in (ex.get("exempt") or [])],
                   blocked=len(ex.get("blocked") or {}),
                   supported=bool(S.router is not None and getattr(S.router, "caps", {}).get("block")))


@app.post("/api/exam")
@admin_required
def api_exam_set():
    j = request.json or {}
    if S.router is None or not getattr(S.router, "caps", {}).get("block"):
        return jsonify(error="unsupported", message="وضع الاختبارات يحتاج راوتراً يدعم الحظر"), 400
    ex = SCHED["exam"]
    if "exempt" in j:
        ex["exempt"] = [R.norm_mac(m) or m for m in (j.get("exempt") or []) if m]
    if "on" in j:
        ex["on"] = bool(j["on"])
        log("تفعيل وضع الاختبارات — حظر كل الأجهزة غير المستثناة" if ex["on"] else "إيقاف وضع الاختبارات — إعادة الأجهزة")
        tg_send("مركز الشبكة: " + ("فُعّل وضع الاختبارات" if ex["on"] else "أُوقف وضع الاختبارات"))
    sched_save()
    exam_apply()
    return api_exam_get()


@app.post("/api/features")
@admin_required
def api_features_set():
    j = request.json or {}
    if "smart_repair" in j:
        CFG["smart_repair"] = bool(j["smart_repair"])
        save_json(CFG_FILE, CFG)
        log("الطابور الذكي للإصلاح: " + ("مفعّل" if CFG["smart_repair"] else "متوقف"))
    return jsonify(ok=True, smart_repair=bool(CFG.get("smart_repair")))


@app.get("/api/features")
@admin_required
def api_features_get():
    return jsonify(smart_repair=bool(CFG.get("smart_repair")))


# ============================================================ 7.3 APIs: تيليجرام + التقرير + التحديث
@app.get("/api/telegram")
@admin_required
def api_telegram_get():
    tg = tg_cfg()
    return jsonify(on=bool(tg.get("on")), chat=tg.get("chat", ""), has_token=bool(tg.get("token_obf")))


@app.post("/api/telegram")
@admin_required
def api_telegram_set():
    j = request.json or {}
    tg = tg_cfg()
    if j.get("token"):
        tg["token_obf"] = _obf(str(j["token"]).strip())
    if "chat" in j:
        tg["chat"] = str(j["chat"]).strip()
    if "on" in j:
        tg["on"] = bool(j["on"])
    CFG["telegram"] = tg
    save_json(CFG_FILE, CFG)
    log("تحديث إعدادات إشعارات تيليجرام (" + ("مفعّلة" if tg.get("on") else "متوقفة") + ")")
    return jsonify(ok=True)


@app.post("/api/telegram/test")
@admin_required
def api_telegram_test():
    if not tg_cfg().get("token_obf") and not tg_cfg().get("on"):
        return jsonify(error="cfg", message="احفظ رمز البوت ومعرّف المحادثة أولاً"), 400
    ok, err = tg_send("مركز الشبكة: اختبار الإشعارات نجح")
    if ok:
        return jsonify(ok=True)
    return jsonify(error="tg", message="فشل الإرسال — تحقق من الرمز والمعرّف (" + err + ")"), 400


@app.get("/api/report/daily")
@admin_required
def api_report_daily():
    return jsonify(report=build_daily_report())


@app.get("/api/report/history")
@admin_required
def api_report_history():
    return jsonify(reports=REPORTS)


@app.get("/api/update")
@admin_required
def api_update_get():
    u = check_update()
    latest = u.get("latest")
    return jsonify(current=VERSION, latest=latest,
                   available=bool(latest and _ver_tuple(latest) > _ver_tuple(VERSION)),
                   page=u.get("page", ""), asset=u.get("asset", ""), notes=u.get("notes", ""),
                   error=u.get("error", ""), checked=u.get("checked", 0),
                   frozen=bool(getattr(sys, "frozen", False)))


@app.post("/api/update/check")
@admin_required
def api_update_check():
    check_update(force=True)
    return api_update_get()


@app.post("/api/update/apply")
@admin_required
def api_update_apply():
    if not getattr(sys, "frozen", False):
        return jsonify(error="mode", message="التحديث التلقائي متاح في النسخة المثبّتة فقط — للنسخة المحمولة نزّل الإصدار الجديد واستبدل الملفات"), 400
    u = check_update(force=True)
    if not (u.get("asset") and u.get("latest") and _ver_tuple(u["latest"]) > _ver_tuple(VERSION)):
        return jsonify(error="none", message="لا يوجد إصدار أحدث حالياً"), 400
    try:
        tmp = Path(tempfile.gettempdir()) / ("NetCenter-Setup-" + u["latest"] + ".exe")
        req = urllib.request.Request(u["asset"], headers={"User-Agent": "NetCenter/" + VERSION})
        with urllib.request.urlopen(req, timeout=300) as r, open(tmp, "wb") as f:
            shutil.copyfileobj(r, f)
        subprocess.Popen([str(tmp), "/VERYSILENT", "/NORESTART", "/SP-", "/SUPPRESSMSGBOXES"])
        log(f"بدأ تثبيت التحديث {u['latest']}")
        threading.Thread(target=lambda: (time.sleep(3), os._exit(0)), daemon=True).start()
        return jsonify(ok=True, message=f"جارٍ تثبيت الإصدار {u['latest']} — شغّل البرنامج من اختصار سطح المكتب بعد دقيقة")
    except Exception as e:
        return jsonify(error="dl", message="تعذر التحديث: " + f"{type(e).__name__}: {e}"), 400


# ============================================================ جدولة استخدام الأجهزة
def _sched_names():
    return {d.get("mac"): d.get("name") for d in (S.devcache or []) if d.get("mac")}


@app.get("/api/schedule")
@admin_required
@need_router
def api_schedule():
    caps = getattr(S.router, "caps", {})
    names = _sched_names()
    out = []
    for sc in SCHED["schedules"]:
        out.append({k: sc.get(k) for k in ("id", "name", "macs", "start", "end", "days", "enabled", "except_until")}
                   | {"blocking": not sched_window_open(sc),
                      "names": [names.get(m) or (DEVMETA.get(m) or {}).get("alias") or (DEVMETA.get(m) or {}).get("host") or m for m in sc.get("macs") or []]})
    clock = None
    if getattr(S.router, "family", "") == "mikrotik":
        clock = safe(lambda: S.router.router_clock(), None)
    return jsonify(schedules=out, caps=caps, supported=bool(caps.get("schedule")), router_clock=clock,
                   server_time=time.strftime("%H:%M"), router_family=getattr(S.router, "family", ""))


@app.post("/api/schedule")
@admin_required
@need_router
def api_schedule_do():
    if not getattr(S.router, "caps", {}).get("schedule"):
        return jsonify(error="unsupported", message="جدولة الاستخدام غير مدعومة في هذا الراوتر"), 400
    j = request.json or {}
    a = j.get("action")
    mikrotik = getattr(S.router, "family", "") == "mikrotik"
    if a == "save":
        sc = j.get("schedule") or {}
        macs = [m for m in (R.norm_mac(x) for x in sc.get("macs") or []) if m]
        hm = lambda v: bool(re.match(r"^([01]?\d|2[0-3]):[0-5]\d$", str(v or "")))
        if not macs:
            return jsonify(error="macs", message="اختر جهازاً واحداً على الأقل"), 400
        if not (hm(sc.get("start")) and hm(sc.get("end"))):
            return jsonify(error="time", message="وقت البداية أو النهاية غير صحيح"), 400
        if sc.get("start") == sc.get("end"):
            return jsonify(error="time", message="وقتا البداية والنهاية متماثلان"), 400
        days = sorted({int(d) for d in sc.get("days") or [] if str(d).isdigit() and 0 <= int(d) <= 6})
        cur = next((x for x in SCHED["schedules"] if x["id"] == sc.get("id")), None)
        if cur is None:
            cur = {"id": secrets.token_hex(4)}
            SCHED["schedules"].append(cur)
        elif mikrotik and cur.get("_applied"):
            safe(lambda: S.router.remove_schedule(cur["id"]), None)
            cur["_applied"] = False
        fmt = lambda v: "%02d:%02d" % tuple(int(x) for x in str(v).split(":"))
        cur.update({"name": str(sc.get("name") or "")[:40], "macs": macs, "start": fmt(sc["start"]), "end": fmt(sc["end"]),
                    "days": days, "enabled": bool(sc.get("enabled", True))})
        sched_save()
        sched_apply()
        log(f"حفظ جدول استخدام ({cur['start']}–{cur['end']}) لـ {len(macs)} جهاز")
        return jsonify(ok=True, id=cur["id"])
    if a == "delete":
        sc = next((x for x in SCHED["schedules"] if x["id"] == j.get("id")), None)
        if sc:
            if mikrotik:
                safe(lambda: S.router.remove_schedule(sc["id"]), None)
            SCHED["schedules"].remove(sc)
            sched_save()
            sched_apply()  # يفك حظر أجهزته ما لم تكن محظورة يدوياً أو بجدول آخر
            log("حذف جدول استخدام")
        return jsonify(ok=True)
    if a == "toggle":
        sc = next((x for x in SCHED["schedules"] if x["id"] == j.get("id")), None)
        if sc:
            sc["enabled"] = bool(j.get("enabled"))
            sched_save()
            sched_apply()
            log(("تفعيل" if sc["enabled"] else "إيقاف") + " جدول استخدام")
        return jsonify(ok=True)
    if a == "except":
        sc = next((x for x in SCHED["schedules"] if x["id"] == j.get("id")), None)
        mins = min(24 * 60, max(1, int(j.get("minutes") or 0)))
        if sc:
            sc["except_until"] = time.time() + mins * 60
            sched_save()
            sched_apply()
            log(f"استثناء مؤقت من الجدول: {mins} دقيقة")
        return jsonify(ok=True, until=(sc or {}).get("except_until", 0))
    if a == "apply":
        sched_apply()
        return jsonify(ok=True)
    return jsonify(error="action"), 400


# ============================================================ إصلاح الشبكة
def _repair_job(say, mac=None, netonly=False, allnet=False, _depth=0):
    ok = True
    if allnet:
        say("إصلاح شبكة الخادم نفسه…")
        try:
            ok = bool(SRV.repair_local(say)) and ok
        except Exception as e:
            say("تعذّر إصلاح الخادم: " + str(e)[:150])
            ok = False
    targets = []
    if mac:
        targets = [mac]
    elif allnet:
        targets = [d["mac"] for d in (S.devcache or []) if d.get("mac") and d["mac"] != "SELF" and d.get("active")]
    if not targets and not allnet:
        say("لا يوجد جهاز محدد")
        return False
    blocked_now = sched_blocked_macs() if S.router is not None else set()
    for m in targets[:60]:
        name = (DEVMETA.get(m) or {}).get("alias") or (AGENTS.get(m) or {}).get("host") or m
        say(f"— {name} —")
        if not netonly and m in AGENTS:
            queue_cmd([m], "repair")
            say("أُرسل أمر الإصلاح للعميل — يعمل خلال دقيقتين ويعيد تطبيق الإعدادات تلقائياً (IP الثابت ومجموعة العمل والطابعات)")
        elif not netonly:
            say("لا يوجد عميل على الجهاز — يُصلَح ما يمكن من جهة الراوتر")
        if S.router is not None and getattr(S.router, "caps", {}).get("static"):
            e = CFG["ipmap"].get(m) or {}
            if e.get("router") and e.get("ip"):
                try:
                    S.router.set_static(m, e["ip"])
                    say("أُعيد حجز IP الثابت في الراوتر")
                except Exception as ex:
                    say("تعذّر حجز IP: " + str(ex)[:120])
                    ok = False
        if S.router is not None and getattr(S.router, "caps", {}).get("block"):
            if m in SCHED["manual_blocked"] or m in blocked_now:
                say("تخطّي الفصل وإعادة الوصل — الجهاز محظور (يدوي أو بموجب جدول)")
            else:
                try:
                    S.router.set_block(m, name, True)
                    time.sleep(5)
                    S.router.set_block(m, "", False)
                    say("فُصل الجهاز 5 ثوانٍ ثم أُعيد وصله")
                except Exception as ex:
                    say("تعذّر الفصل وإعادة الوصل: " + str(ex)[:120])
                    ok = False
    say("اكتمل الإصلاح" if ok else "اكتمل الإصلاح مع ملاحظات — راجع الأسطر أعلاه")
    if not ok and _depth == 0 and not allnet:
        say("الطابور الذكي: إعادة المحاولة من جهة الراوتر بعد دقيقة…")
        time.sleep(60)
        ok = _repair_job(say, mac=mac, netonly=netonly, allnet=False, _depth=1)
    if not ok and _depth == 1 and CFG.get("smart_repair") and S.router is not None and getattr(S.router, "caps", {}).get("reboot"):
        say("الطابور الذكي: الخطوات المعتادة لم تُجدِ — إعادة تشغيل الراوتر (مفعّلة من الإعدادات)…")
        try:
            S.router.reboot()
            log("الطابور الذكي: أُعيد تشغيل الراوتر بعد تعذّر الإصلاح")
            tg_send("مركز الشبكة: تعذّر إصلاح جهاز تلقائياً، فأُعيد تشغيل الراوتر (الطابور الذكي)")
            S.router = None
            S.next_router_try = time.time() + 45
            say("أُعيد تشغيل الراوتر — سيعود الاتصال خلال دقيقة تقريباً")
        except Exception as e:
            say("تعذّرت إعادة تشغيل الراوتر: " + str(e)[:120])
    elif not ok and _depth == 1:
        say("الطابور الذكي: استنفدت الخطوات التلقائية — راجع الجهاز يدوياً أو فعّل إعادة تشغيل الراوتر من الإعدادات")
    return ok


@app.post("/api/repair")
@admin_required
def api_repair():
    j = request.json or {}
    allnet = bool(j.get("all"))
    mac = R.norm_mac(j.get("mac") or "") or str(j.get("mac") or "")
    if not allnet and not mac:
        return jsonify(error="mac", message="حدّد جهازاً أو الشبكة كلها"), 400
    jid = SV.start_job("إصلاح الشبكة" + (" (كل الأجهزة)" if allnet else ""), _repair_job, mac or None, bool(j.get("net")), allnet)
    log("بدء إصلاح الشبكة" + (" لكل الأجهزة" if allnet else " لجهاز " + mac))
    return jsonify(ok=True, job=jid)


# ============================================================ تشخيص الأعطال
def _printer_port_open(ip, port):
    if CFG.get("router_url") == "demo":
        return ip != "192.168.8.50"  # في العرض التجريبي: الطابعة معطلة لإظهار التنبيه
    return SV.tcp_open(ip, port, 1.2)


def run_health_check():
    """يكتشف الأعطال ويحدّث S.alerts بمفاتيح miss_/dup_/nonet_/prn_/disk_/reb_ وزر إصلاح لكل تنبيه."""
    now = time.time()
    found = set()

    def alert(key, level, msg, **kw):
        found.add(key)
        raise_alert(key, level, msg, **kw)

    # 1) جهاز اختفى فجأة
    active = {d["mac"] for d in (S.devcache or []) if d.get("active") and d.get("mac") and d["mac"] != "SELF"}
    seen = S.seen_active
    for m in active:
        seen[m] = now
    for m, t0 in list(seen.items()):
        if m in active or (m in AGENTS and agent_online(AGENTS[m])):
            continue
        if now - t0 < 300 or now - float((DEVMETA.get(m) or {}).get("first", now)) < 600:
            continue
        name = (DEVMETA.get(m) or {}).get("alias") or (DEVMETA.get(m) or {}).get("host") or m
        alert("miss_" + m, "a", f"اختفى الجهاز {name} عن الشبكة منذ {int((now - t0) / 60)} دقيقة — قد يكون كابلاً فُصل أو جهازاً معلقاً", fix="repair_net", mac=m)
    # 2) IP مكرر
    ips = {}
    for d in (S.devcache or []):
        if d.get("active") and d.get("ip"):
            ips.setdefault(d["ip"], []).append(d.get("name") or d.get("mac") or "?")
    for ip, ns in ips.items():
        if len(ns) > 1:
            alert("dup_" + ip, "r", f"عنوان IP مكرر ({ip}) على {len(ns)} أجهزة: {'، '.join(ns[:3])} — احجز عناوين ثابتة من صفحة الأجهزة", fix="ipmap")
    # 3) تقارير العملاء: بلا إنترنت، قرص ممتلئ، يحتاج إعادة تشغيل
    for m, a in AGENTS.items():
        if not agent_online(a):
            continue
        nm = a.get("host") or m
        chk = a.get("checks") or {}
        if chk.get("internet") is False and chk.get("router"):
            alert("nonet_" + m, "a", f"{nm}: متصل بالشبكة لكن بلا إنترنت — غالباً DNS أو بوابة خاطئة", fix="repair", mac=m)
        try:
            if float(a.get("disk_pct") or 0) >= 90:
                alert("disk_" + m, "a", f"{nm}: القرص شبه ممتلئ ({int(float(a.get('disk_pct')))}% — متبقٍ {a.get('disk_free_gb', '?')} جيجا)", fix="repair", mac=m)
        except Exception:
            pass
        if a.get("restart"):
            alert("reb_" + m, "a", f"{nm}: يحتاج إعادة تشغيل لإكمال الإعدادات", fix="restart_pc", mac=m)
    # 4) طابعة لا تستجيب على منافذ الطباعة
    for d in (S.devcache or []):
        if not d.get("active") or not d.get("ip"):
            continue
        meta = DEVMETA.get(d.get("mac") or "", {})
        if (meta.get("kind") or dev_kind(d.get("name") or "")) != "printer":
            continue
        if not any(_printer_port_open(d["ip"], p) for p in (9100, 631, 515)):
            alert("prn_" + d["ip"], "a", f"الطابعة {d.get('name') or d['ip']} لا تستجيب على منافذ الطباعة (9100/631/515) — تحقق من تشغيلها وكابلها", fix="repair_net", mac=d.get("mac"), ip=d["ip"])
    # 5) قرص الخادم نفسه
    try:
        du = shutil.disk_usage(str(DATA))
        pct = 100 * (du.total - du.free) / max(1, du.total)
        if pct >= 90 or du.free < 5 * 1024 ** 3:
            alert("disk_server", "r", f"قرص الخادم شبه ممتلئ ({int(pct)}% — متبقٍ {du.free / 1024 ** 3:.0f} جيجا) — انقل النسخ الاحتياطية أو احذف ملفات قديمة", fix="repair")
    except Exception:
        pass
    # إزالة تنبيهات زالت أسبابها
    for k in [k for k in S.alerts if k.split("_")[0] in ("miss", "dup", "nonet", "prn", "disk", "reb") and k not in found]:
        clear_alert(k)
    S.health = {"t": now}
    return dict(S.alerts)


def healthpoller():
    while True:
        time.sleep(60)
        try:
            if S.router is not None or AGENTS:
                run_health_check()
        except Exception:
            pass


@app.get("/api/health")
@admin_required
def api_health():
    return jsonify(alerts=list(S.alerts.values()), t=(S.health or {}).get("t"))


@app.post("/api/health/check")
@admin_required
def api_health_check():
    return jsonify(alerts=list(run_health_check().values()), t=time.time())


# ============================================================ local network: wake-on-LAN, LAN scan
@app.post("/api/wol")
@admin_required
def api_wol():
    mac = (request.json or {}).get("mac", "")
    try:
        bc = ".".join(R.local_ip().split(".")[:3]) + ".255"
        SV.wake_on_lan(mac, bc)
        SV.wake_on_lan(mac)
        log("إرسال أمر تشغيل عن بعد إلى " + mac)
        return jsonify(ok=True)
    except Exception as e:
        return jsonify(error="wol", message=str(e)), 400


@app.post("/api/lanscan")
@admin_required
def api_lanscan():
    if CFG.get("router_url") == "demo":
        S.lanscan["7C:2E:BD:10:20:30"] = {"mac": "7C:2E:BD:10:20:30", "ip": "192.168.8.2", "name": "Switch-Lab", "iface": "", "band": "cable",
                                          "active": True, "blocked": False, "static": None}
    else:
        for d in R.lan_scan():
            if d.get("mac") and d["mac"] != "SELF":
                S.lanscan[d["mac"]] = d
    S.lanscan_t = time.time()
    if S.router is not None:
        refresh_devices()
    return jsonify(ok=True, found=len(S.lanscan))


# ============================================================ web / internet tools
@app.get("/api/tools/overview")
@admin_required
def api_tools_overview():
    demo = CFG.get("router_url") == "demo"
    if demo:
        pub = {"ip": "188.54.12.97", "isp": "AS48237 Zain KSA", "city": "Riyadh", "country": "SA"}
        lat = [{"host": h, "name": n, "ms": round(random.uniform(18, 95), 1) if h != "tiktok.com" or not CFG.get("_demo_block") else None} for h, n in SV.SERVICES]
    else:
        from concurrent.futures import ThreadPoolExecutor
        with ThreadPoolExecutor(2) as ex:
            f1, f2 = ex.submit(SV.public_info), ex.submit(SV.latency_all)
            pub, lat = f1.result(), f2.result()
    gw = (S.router.dhcp() or {}).get("routerIp") if S.router is not None and getattr(S.router, "caps", {}).get("static") else R.default_gateway()
    return jsonify(public=pub, latency=lat, local={"ip": R.local_ip(), "gateway": gw or "", "host": socket.gethostname()})


@app.post("/api/tools/run")
@admin_required
def api_tools_run():
    j = request.json or {}
    t, q = j.get("tool"), (j.get("q") or "").strip()
    try:
        if t == "dns":
            return jsonify(SV.dns_lookup(q))
        if t == "http":
            return jsonify(SV.http_check(q))
        if t == "port":
            host, _, port = q.rpartition(":")
            if not host or not port.isdigit():
                raise RuntimeError("اكتب العنوان:المنفذ مثل 192.168.8.50:9100")
            ms = SV.tcp_latency(host, int(port), 2.5)
            return jsonify(host=host, port=int(port), open=ms is not None, ms=ms)
        if t == "ping":
            return jsonify(SV.check_host(q, (80, 443, 445)) if re.match(r"^(\d{1,3}\.){3}\d{1,3}$", q) else dict(SV.dns_lookup(q), ms=SV.tcp_latency(q)))
        if t == "trace":
            jid = SV.start_job("تتبع المسار إلى " + q, SV.traceroute, q)
            return jsonify(ok=True, job=jid)
    except RuntimeError as e:
        return jsonify(error="tool", message=str(e)), 400
    return jsonify(error="tool"), 400


# ============================================================ website blocking (router URL filter)
@app.get("/api/urlfilter")
@admin_required
@need_router
def api_url_get():
    return jsonify(domains=S.router.url_list(), caps=getattr(S.router, "caps", {}))


@app.post("/api/urlfilter")
@admin_required
@need_router
def api_url_set():
    doms = []
    for d in (request.json or {}).get("domains", []):
        d = re.sub(r"^https?://", "", str(d).strip().lower()).split("/")[0]
        if re.match(r"^[a-z0-9.\-]{3,120}$", d) and d not in doms:
            doms.append(d)
    S.router.url_set(doms[:64])
    log("تحديث المواقع المحجوبة: " + (", ".join(doms[:6]) or "لا شيء"))
    return jsonify(ok=True, domains=doms)


# ============================================================ remote access (from anywhere)
REMOTE_DEMO = os.environ.get("NETCENTER_ROUTER") == "demo" or not SV.IS_WIN
REMOTE = SV.DemoRemote() if REMOTE_DEMO else SV.Remote()
CFG.setdefault("remote", {"provider": "ngrok", "auto": True, "domain": "", "token_obf": ""})


def _obf(x: str) -> str:
    key = hashlib.sha256(CFG["secret"].encode()).digest()
    return base64.b64encode(bytes(b ^ key[i % len(key)] for i, b in enumerate(x.encode()))).decode()


def _unobf(x: str) -> str:
    if not x:
        return ""
    key = hashlib.sha256(CFG["secret"].encode()).digest()
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(base64.b64decode(x))).decode()


NGROK = (SV.DemoNgrok if REMOTE_DEMO else SV.NgrokRemote)(lambda: (_unobf(CFG["remote"].get("token_obf", "")), CFG["remote"].get("domain", "")))


def active_remote():
    return NGROK if CFG["remote"].get("provider") == "ngrok" else REMOTE


def is_remote_request() -> bool:
    h = request.headers
    return bool(h.get("Cf-Connecting-Ip") or h.get("Cf-Ray") or h.get("Ngrok-Trace-Id") or h.get("X-Forwarded-For")
                or (h.get("Host", "").split(":")[0].endswith((".ngrok-free.app", ".ngrok-free.dev", ".ngrok.app", ".ngrok.dev", ".trycloudflare.com"))))


@app.before_request
def remote_guard():
    if is_remote_request():
        p = request.path
        # من الإنترنت: صفحة الملفات فقط إن كان لها رمز، ومسارات الربط معطلة
        if p.startswith(("/api/agent", "/join", "/api/launcher")):
            return jsonify(error="remote", message="غير متاح من خارج الشبكة"), 403
        if (p.startswith("/api/share") or p in ("/share", "/api/print", "/api/printers")) and not CFG.get("share_pin") and not session.get("admin"):
            return jsonify(error="remote", message="صفحة الملفات من خارج الشبكة تحتاج رمزاً — ضعه من البرنامج"), 403


@app.get("/api/remote")
@admin_required
def api_remote():
    R0 = CFG["remote"]
    return jsonify(provider=R0.get("provider", "ngrok"), auto=bool(R0.get("auto")), ngrok=NGROK.status(), cloudflare=REMOTE.status(),
                   pin_strong=len_pin_ok(), remote_now=is_remote_request(), has_token=bool(R0.get("token_obf")))


def len_pin_ok() -> bool:
    return int(CFG.get("pin_len") or 0) >= 6


@app.post("/api/remote")
@admin_required
def api_remote_set():
    j = request.json or {}
    a = j.get("action")
    R0 = CFG["remote"]
    try:
        if a == "config":
            if "provider" in j and j["provider"] in ("ngrok", "cloudflare"):
                active_remote().stop()
                R0["provider"] = j["provider"]
            if "auto" in j:
                R0["auto"] = bool(j["auto"])
            if j.get("token"):
                tok = re.sub(r"\s", "", str(j["token"]))
                if not re.match(r"^[A-Za-z0-9_\-]{20,120}$", tok):
                    return jsonify(error="token", message="رمز ngrok غير صحيح — انسخه كاملاً من صفحة Your Authtoken"), 400
                R0["token_obf"] = _obf(tok)
            if "domain" in j:
                dom = re.sub(r"^https?://", "", str(j["domain"]).strip().lower()).strip("/")
                if dom and not re.match(r"^[a-z0-9\-]+(\.[a-z0-9\-]+)*\.(ngrok-free\.app|ngrok\.app|ngrok\.dev|ngrok-free\.dev)$", dom):
                    return jsonify(error="domain", message="النطاق يكون مثل: name.ngrok-free.app (من صفحة Domains في ngrok)"), 400
                R0["domain"] = dom
            save_json(CFG_FILE, CFG)
            return jsonify(ok=True)
        rem = active_remote()
        if a == "install":
            return jsonify(ok=True, job=SV.start_job("تثبيت أداة الرابط الثابت" if rem is NGROK else "تثبيت أداة الوصول الآمن", rem.install))
        if a == "start":
            if not len_pin_ok():
                return jsonify(error="pin", message="قبل فتح الوصول من الإنترنت غيّر رمز المسؤول إلى 6 أرقام أو أكثر (المزيد ← الإعدادات)"), 400
            st = rem.start(RUN["port"] or CFG["port"])
            R0["on"] = True
            save_json(CFG_FILE, CFG)
            log("فتح الوصول البعيد: " + (st.get("url") or ""))
            return jsonify(st)
        if a == "stop":
            rem.stop()
            R0["on"] = False
            save_json(CFG_FILE, CFG)
            log("إغلاق الوصول البعيد")
            return jsonify(rem.status())
    except RuntimeError as e:
        return jsonify(error="remote", message=str(e)), 400
    return jsonify(error="action"), 400


# ============================================================ main
def main():
    for st in (sys.stdout, sys.stderr):
        try:
            st.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    port = int(os.environ.get("NETCENTER_PORT") or CFG["port"])
    RUN["port"] = port
    threading.Thread(target=poller, daemon=True).start()
    threading.Thread(target=devpoller, daemon=True).start()
    threading.Thread(target=schedpoller, daemon=True).start()
    threading.Thread(target=healthpoller, daemon=True).start()
    threading.Thread(target=dailypoller, daemon=True).start()
    threading.Thread(target=usagepoller, daemon=True).start()

    def remote_autostart():
        time.sleep(4)
        R0 = CFG["remote"]
        if R0.get("auto") and R0.get("on") and len_pin_ok():
            try:
                st = active_remote().start(port)
                log("تشغيل الرابط الثابت تلقائياً: " + (st.get("url") or ""))
                print("  الرابط من أي مكان: " + (st.get("url") or ""))
            except Exception as e:
                log("تعذّر تشغيل الرابط الثابت تلقائياً: " + str(e))
    threading.Thread(target=remote_autostart, daemon=True).start()
    url = f"http://{R.local_ip()}:{port}"
    print("=" * 60)
    print("  مركز الشبكة NetCenter " + VERSION)
    print(f"  من هذا الكمبيوتر:   http://localhost:{port}")
    print(f"  من الآيفون والأجهزة: {url}")
    print(f"  صفحة الملفات:       {url}/share")
    print("  أغلق هذه النافذة لإيقاف البرنامج")
    print("=" * 60)
    try:
        import segno
        segno.make(url).terminal(compact=True)
    except Exception:
        pass
    try:
        (DATA / "running.txt").write_text(url, "utf-8")
    except Exception:
        pass
    if "--no-browser" not in sys.argv and not os.environ.get("NETCENTER_NO_BROWSER"):
        threading.Timer(1.5, lambda: webbrowser.open(f"http://localhost:{port}")).start()
    try:
        from waitress import serve
        serve(app, host="0.0.0.0", port=port, threads=12, channel_timeout=600, max_request_body_size=4 * 1024 ** 3)
    except ImportError:
        app.run(host="0.0.0.0", port=port, threaded=True)


if __name__ == "__main__":
    if len(sys.argv) >= 4 and sys.argv[1] == "--sql-backup":
        print(SRV.sql_backup_now(sys.argv[2], sys.argv[3]))
        sys.exit(0)
    main()
