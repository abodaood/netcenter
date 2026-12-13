"""
مركز الشبكة — طبقة الاتصال بالراوتر
يدعم راوترات Huawei HiLink (5G CPE Pro, B535, B818, E5xxx ...) عبر مكتبة huawei-lte-api،
ونمط "demo" لراوتر محاكى للتجربة بدون جهاز.
"""
from __future__ import annotations

import random
import re
import socket
import subprocess
import threading
import time
import urllib.request

BAND_INFO = {1: "2100", 3: "1800", 5: "850", 7: "2600", 8: "900", 20: "800", 28: "700", 32: "1500",
             34: "2000", 38: "2600 TDD", 39: "1900 TDD", 40: "2300 TDD", 41: "2500 TDD", 42: "3500 TDD", 43: "3700 TDD"}


def bands_from_mask(hexmask: str) -> list[int]:
    try:
        m = int(str(hexmask), 16)
    except Exception:
        return []
    return [i + 1 for i in range(64) if (m >> i) & 1]


def mask_from_bands(bands: list[int]) -> str:
    m = 0
    for b in bands:
        b = int(b)
        if 1 <= b <= 64:
            m |= 1 << (b - 1)
    return format(m, "X")


def norm_mask(hexmask) -> str:
    """توحيد صيغة القناع للمقارنة: الراوتر قد يعيده بأصفار بادئة أو أحرف صغيرة
    (مثال: 000000000800C5 مقابل 800C5) — المقارنة النصية المباشرة كانت تجعل
    «التثبيت الدائم» يعيد إرسال القفل كل دقيقة ويقطع الاتصال بلا سبب."""
    try:
        return format(int(str(hexmask or "0").strip() or "0", 16), "X")
    except Exception:
        return str(hexmask or "").strip().upper().lstrip("0") or "0"


def masks_equal(a, b) -> bool:
    return norm_mask(a) == norm_mask(b)


# قناع «كل الترددات» الذي تعيده هواوي — ليس قائمة ترددات مدعومة فعلياً
ALL_BANDS_MASK = "7FFFFFFFFFFFFFFF"


def parse_allowed_bands(entries) -> tuple[list[int], str]:
    """استخراج الترددات المدعومة من LTEBandList.

    الصيغة المعتادة: عنصر واحد مجمّع (LTE BC1/LTE BC3/... بقيمة قناعها)
    ثم عنصر «All bands» بقيمة 7FFF... — وبعض الفيرمويرات تسرد كل تردد
    في عنصر مستقل. الكود القديم كان يأخذ أول عنصر غير «All» فقط، فإذا
    كان السرد فردياً ظهر تردد واحد ورفض الراوتر/البرنامج دمج الباقي.
    الحل: اتحاد كل العناصر عدا قناع «الكل»، مع الاستعانة بأرقام BC في الاسم.
    """
    union = 0
    default = ""
    for x in entries or []:
        if not isinstance(x, dict):
            continue
        val = norm_mask(x.get("Value") or "")
        name = str(x.get("Name") or "")
        # قناع «الكل» يأتي بصيغتين (7FFF... بـ15 أو 14 خانة F) — أي قناع
        # بأكثر من 32 بتاً ليس قائمة ترددات حقيقية لأي راوتر منزلي
        if not val or val == "0" or bin(int(val, 16)).count("1") > 32:
            continue
        try:
            union |= int(val, 16)
        except Exception:
            pass
        for n in re.findall(r"BC(\d{1,2})", name, re.I):
            b = int(n)
            if 1 <= b <= 64:
                union |= 1 << (b - 1)
        if not default:
            default = val
    if not union:
        return [], ALL_BANDS_MASK
    bands = [i + 1 for i in range(64) if (union >> i) & 1]
    return bands, format(union, "X")


def num(s):
    m = re.search(r"-?\d+(\.\d+)?", str(s or ""))
    return float(m.group(0)) if m else None


def nr_band(arfcn):
    if not arfcn:
        return ""
    n = arfcn
    if 620000 <= n <= 653333: return "n78"
    if 653333 < n <= 680000: return "n77"
    if 499200 <= n <= 537999: return "n41"
    if 151600 <= n <= 160600: return "n28"
    if 422000 <= n <= 434000: return "n1"
    if 361000 <= n <= 376000: return "n3"
    if n >= 2016667: return "mmWave"
    return ""


def as_list(x):
    if x is None:
        return []
    return x if isinstance(x, list) else [x]


def norm_mac(m: str) -> str:
    m = (m or "").strip().upper().replace("-", ":")
    return m


def score_band(m: dict) -> float:
    if not m or not m.get("ok"):
        return -999
    s = 0.0
    def c(x, a, b): return max(a, min(b, x))
    if m.get("has5g"):
        s += 50 + c(m.get("nrSinr") if m.get("nrSinr") is not None else -10, -10, 30) * 1.5 \
             + c((m.get("nrRsrp") if m.get("nrRsrp") is not None else -120) + 120, 0, 60) * 0.3
    s += c(m.get("sinr") if m.get("sinr") is not None else -10, -10, 30) \
         + c((m.get("rsrp") if m.get("rsrp") is not None else -120) + 120, 0, 60) * 0.3 + (m.get("lteBw") or 0) * 0.5
    return round(s)


# ---------------------------------------------------------------- discovery
def default_gateway() -> str | None:
    """أقرب تخمين لعنوان الراوتر: البوابة الافتراضية للجهاز."""
    try:
        out = subprocess.run(["ipconfig"], capture_output=True, text=True, timeout=5, errors="ignore", creationflags=0x08000000).stdout
        for g in re.findall(r"(?:Default Gateway|البوابة الافتراضية)[ .]*:\s*((?:\d+\.){3}\d+)", out):
            return g
    except Exception:
        pass
    try:
        out = subprocess.run(["ip", "route"], capture_output=True, text=True, timeout=5).stdout
        m = re.search(r"default via ((?:\d+\.){3}\d+)", out)
        if m:
            return m.group(1)
    except Exception:
        pass
    return None


def local_ip() -> str:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]
    except Exception:
        return "127.0.0.1"
    finally:
        s.close()


BRANDS = [  # (family, label, regex on page/title/headers)
    ("huawei", "Huawei", r"huawei|hilink|HUAWEI"),
    ("zte", "ZTE", r"\bZTE\b|ZXHN|\bMF\d{3}\b|\bMC\d{3}\b"),
    ("tplink", "TP-Link", r"tp-?link|\bTL-[A-Z]{2,}\d|\bArcher [A-Z]{1,2}\d"),
    ("nokia", "Nokia", r"nokia|alcatel|FastMile"),
    ("dlink", "D-Link", r"d-?link"),
    ("netgear", "NETGEAR", r"netgear"),
    ("mikrotik", "MikroTik", r"mikrotik|routeros"),
    ("asus", "ASUS", r"\bASUS\b|asuswrt|RT-AX\d"),
    ("xiaomi", "Xiaomi", r"xiaomi|miwifi"),
    ("tenda", "Tenda", r"tenda"),
    ("sagemcom", "Sagemcom", r"sagemcom"),
]


def _fetch(url: str, timeout=2.5, limit=30000) -> tuple[str, dict]:
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 NetCenter"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read(limit).decode("utf-8", "ignore"), dict(r.headers)


def identify(ip: str) -> dict | None:
    """يتعرّف على ماركة الراوتر من صفحته دون تسجيل دخول."""
    url = f"http://{ip}/"
    try:
        body, _ = _fetch(f"http://{ip}/api/webserver/SesTokInfo")
        if "<SesInfo>" in body or "<TokInfo>" in body:
            label = "Huawei HiLink"
            try:
                info, _ = _fetch(f"http://{ip}/api/device/basic_information")
                m = re.search(r"<spreadname_en>(.*?)</spreadname_en>", info, re.I) or re.search(r"<devicename>(.*?)</devicename>", info, re.I)
                if m and m.group(1).strip():
                    label = "Huawei " + m.group(1).strip()
            except Exception:
                pass
            return {"ip": ip, "url": url, "login": url, "family": "huawei", "brand": "Huawei", "label": label, "full": True}
    except Exception:
        pass
    try:
        body, hdr = _fetch(url)
    except Exception:
        return None
    title = (re.search(r"<title[^>]*>(.*?)</title>", body, re.S | re.I) or [None, ""])[1].strip()
    blob = " ".join([title, body[:20000], hdr.get("Server", ""), hdr.get("WWW-Authenticate", "")])
    fam, brand = "other", ""
    for f, label, rx in BRANDS:
        if re.search(rx, blob, re.I):
            fam, brand = f, label
            break
    return {"ip": ip, "url": url, "login": url, "family": fam, "brand": brand,
            "label": (brand + (" — " + title if title and brand.lower() not in title.lower() else "")) if brand else (title or ip),
            "full": fam in ("huawei", "mikrotik", "tplink"), "needs_user": fam == "mikrotik"}


def detect_router(candidates: list[str] | None = None) -> dict:
    """يبحث عن الراوتر في الشبكة الحالية ويتعرّف على نوعه."""
    tried = []
    cands = list(candidates or [])
    gw = default_gateway()
    for c in [gw, "192.168.8.1", "192.168.1.1", "192.168.0.1", "192.168.100.1", "192.168.3.1", "192.168.31.1", "10.0.0.1", "192.168.10.1"]:
        if c and c not in cands:
            cands.append(c)
    for ip in cands:
        tried.append(ip)
        r = identify(ip)
        if r:
            r.update(found=True, gateway=gw, tried=tried)
            return r
    return {"found": False, "tried": tried, "gateway": gw}


# ---------------------------------------------------------------- LAN scan (any router)
def lan_scan(timeout=0.35) -> list[dict]:
    """يكتشف الأجهزة على الشبكة المحلية بأي راوتر: مسح ping ثم جدول ARP."""
    from concurrent.futures import ThreadPoolExecutor
    me = local_ip()
    if me.startswith("127."):
        return []
    base = ".".join(me.split(".")[:3])
    win = platform_is_windows()

    def ping(i):
        ip = f"{base}.{i}"
        cmd = ["ping", "-n", "1", "-w", str(int(timeout * 1000)), ip] if win else ["ping", "-c", "1", "-W", "1", ip]
        try:
            subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=3,
                           creationflags=0x08000000 if win else 0)
        except Exception:
            pass
    with ThreadPoolExecutor(64) as ex:
        list(ex.map(ping, range(1, 255)))
    out = {}
    try:
        if win:
            txt = subprocess.run(["arp", "-a"], capture_output=True, text=True, timeout=5, errors="ignore",
                                 creationflags=0x08000000).stdout
            for ip, mac in re.findall(r"((?:\d+\.){3}\d+)\s+([0-9a-fA-F]{2}(?:-[0-9a-fA-F]{2}){5})\s+\w+", txt):
                if ip.startswith(base + ".") and not mac.lower().startswith(("ff-ff", "01-00-5e")):
                    out[ip] = norm_mac(mac)
        else:
            txt = subprocess.run(["ip", "neigh"], capture_output=True, text=True, timeout=5).stdout
            for ip, mac in re.findall(r"((?:\d+\.){3}\d+) .*?lladdr ([0-9a-f:]{17})", txt):
                if ip.startswith(base + "."):
                    out[ip] = norm_mac(mac)
    except Exception:
        pass

    def name(ip):
        try:
            return socket.gethostbyaddr(ip)[0].split(".")[0]
        except Exception:
            return ""
    ips = list(out)
    with ThreadPoolExecutor(32) as ex:
        names = list(ex.map(name, ips))
    devs = [{"mac": out[ip], "ip": ip, "name": n, "iface": "", "band": "", "active": True, "blocked": False, "static": None}
            for ip, n in zip(ips, names)]
    devs.append({"mac": "SELF", "ip": me, "name": socket.gethostname(), "iface": "", "band": "", "active": True,
                 "blocked": False, "static": None, "self": True})
    return devs


def platform_is_windows():
    import platform
    return platform.system() == "Windows"


def internet_ok(timeout=2.5) -> bool:
    for host in (("1.1.1.1", 443), ("8.8.8.8", 53)):
        try:
            socket.create_connection(host, timeout=timeout).close()
            return True
        except Exception:
            continue
    return False


# ---------------------------------------------------------------- real Huawei
class HuaweiRouter:
    family = "huawei"

    def __init__(self, url: str, username: str, password: str):
        self.url = url if url.endswith("/") else url + "/"
        self.username = username or "admin"
        self.password = password or ""
        self._conn = None
        self._client = None
        self.lock = threading.RLock()
        self.caps = {"signal": True, "bands": True, "block": True, "static": True, "wifi": True, "reboot": True, "urlfilter": True, "vpn": True}

    # ---- session
    def connect(self):
        from huawei_lte_api.Client import Client
        from huawei_lte_api.Connection import Connection
        self.close()
        self._conn = Connection(self.url, username=self.username, password=self.password, timeout=8)
        self._client = Client(self._conn)
        return True

    def close(self):
        try:
            if self._client is not None:
                try:
                    self._client.user.logout()
                except Exception:
                    pass
            if self._conn is not None:
                self._conn.close()
        except Exception:
            pass
        self._conn = self._client = None

    # أخطاء الدخول (كلمة مرور خاطئة أو قفل مؤقت) — لا يعاد إرسالها أبداً
    _AUTH_MARKERS = ("108006", "108007", "125004", "125005", "auth-backoff")

    def _call(self, fn):
        with self.lock:
            if getattr(self, "_fail_until", 0) > time.time():
                raise RuntimeError("auth-backoff: توقف مؤقت بعد محاولات دخول فاشلة")
            if self._client is None:
                self.connect()
            try:
                return fn(self._client)
            except Exception as e:  # session expired → login again once
                name = type(e).__name__
                s = str(e)
                if any(m in s for m in self._AUTH_MARKERS):
                    self._fails = getattr(self, "_fails", 0) + 1
                    self.close()
                    if self._fails >= 3:
                        # 10 دقائق توقف كامل — حماية من قفل الراوتر لمحاولات كلمة المرور
                        self._fail_until = time.time() + 600
                    raise
                self._fails = 0
                if "Login" in name or "Csrf" in name or "Token" in name or "125" in s or "100003" in s:
                    self.connect()
                    return fn(self._client)
                raise

    # ---- reads
    def info(self) -> dict:
        d = self._call(lambda c: c.device.information())
        return {"model": d.get("DeviceName") or "", "sw": d.get("SoftwareVersion") or "", "hw": d.get("HardwareVersion") or "",
                "imei": "", "family": "huawei", "name": "Huawei " + (d.get("DeviceName") or "HiLink")}

    def status(self) -> dict:
        def f(c):
            s = c.device.signal()
            st = c.monitoring.status()
            tr = c.monitoring.traffic_statistics()
            nm = c.net.net_mode()
            # القراءات البطيئة التغيّر تُقرأ كل دقيقة فقط (أسرع)
            slow = getattr(self, "_slow", None)
            if not slow or time.time() - slow[0] > 60:
                try:
                    ms = c.monitoring.month_statistics()
                except Exception:
                    ms = {}
                try:
                    plmn = c.net.current_plmn()
                except Exception:
                    plmn = {}
                self._slow = slow = (time.time(), ms, plmn)
            return s, st, tr, nm, slow[1], slow[2]
        s, st, tr, nm, ms, plmn = self._call(f)
        nr_arfcn = None
        m = re.search(r"DL:(\d+)", str(s.get("nrearfcn") or ""))
        if m:
            nr_arfcn = int(m.group(1))
        r = {
            "t": time.time(),
            "lteBand": int(num(s.get("band")) or 0) or None, "lteBw": num(s.get("dlbandwidth")),
            "lteUlBw": num(s.get("ulbandwidth")), "rssi": num(s.get("rssi")),
            "dlFreq": str(s.get("dlfrequency") or ""), "ulFreq": str(s.get("ulfrequency") or ""),
            "wanIp": str(st.get("WanIPAddress") or ""), "netType": str(st.get("CurrentNetworkType") or ""),
            "rsrp": num(s.get("rsrp")), "rsrq": num(s.get("rsrq")), "sinr": num(s.get("sinr")),
            "nrRsrp": num(s.get("nrrsrp")), "nrRsrq": num(s.get("nrrsrq")), "nrSinr": num(s.get("nrsinr")),
            "nrBw": num(s.get("nrdlbandwidth")), "nrArfcn": nr_arfcn, "nr": nr_band(nr_arfcn),
            "connected": str(st.get("ConnectionStatus")) == "901",
            "signalIcon": int(num(st.get("SignalIcon")) or 0),
            "dl": (num(tr.get("CurrentDownloadRate")) or 0) * 8 / 1e6, "ul": (num(tr.get("CurrentUploadRate")) or 0) * 8 / 1e6,
            "uptime": int(num(tr.get("CurrentConnectTime")) or 0),
            "monthDl": num(ms.get("CurrentMonthDownload")), "monthUl": num(ms.get("CurrentMonthUpload")),
            "lteMask": norm_mask(nm.get("LTEBand") or ""), "netMode": nm.get("NetworkMode"), "netBand": nm.get("NetworkBand"),
            "operator": plmn.get("FullName") or plmn.get("ShortName") or "",
            # هوية الخلية الخادمة — أساس ميزة اكتشاف الأبراج
            "cellId": int(num(s.get("cell_id")) or 0) or None,
            "pci": int(num(s.get("pci")) or 0) or None,
            "earfcn": int(num(s.get("earfcn") or s.get("dlfrequency")) or 0) or None,
            "plmn": str(s.get("plmn") or plmn.get("Numeric") or "").strip(),
            "tac": str(s.get("tac") or "").strip(),
        }
        if r["cellId"]:
            r["enbId"] = r["cellId"] >> 8          # eNodeB = Cell ID ÷ 256
            r["sector"] = r["cellId"] & 0xFF       # القطاع داخل البرج
        else:
            r["enbId"] = r["sector"] = None
        r["has5g"] = r["nrRsrp"] is not None
        return r

    def allowed_bands(self) -> tuple[list[int], str]:
        d = self._call(lambda c: c.net.net_mode_list())
        lst = as_list((d.get("LTEBandList") or {}).get("LTEBand"))
        bands, default = parse_allowed_bands(lst)
        if bands:
            return bands, default
        # فيرموير لا يسرد إلا «All bands»: جرّب القناع الحالي إن لم يكن قناع الكل
        try:
            cur = norm_mask(self._call(lambda c: c.net.net_mode()).get("LTEBand") or "")
            if cur and not masks_equal(cur, ALL_BANDS_MASK):
                return bands_from_mask(cur), cur
        except Exception:
            pass
        return [], ALL_BANDS_MASK

    def set_lte_mask(self, mask: str):
        """قفل/دمج الترددات مع سلسلة بدائل عند رفض المعاملات (100006/100005).

        سبب الخطأ الشائع: قناع 3G (NetworkBand) المخزّن في الراوتر غير صالح
        مع الوضع الحالي، أو وضع شبكة 5G لا تعرفه المكتبة، أو فيرموير يطلب
        القناع مكمّلاً لـ16 خانة. نجرب البدائل الآمنة بالترتيب ولا نكرر
        المحاولة أبداً عند أخطاء الدخول/القفل.
        """
        mask = norm_mask(mask)

        def f(c):
            nm = c.net.net_mode()
            mode = str(nm.get("NetworkMode") or "00")
            nb = str(nm.get("NetworkBand") or "3FFFFFFF")
            attempts = [
                (mask, nb, mode),                       # الوضع الحالي كما هو
                (mask, "3FFFFFFF", mode),               # قناع 3G القياسي الكامل
                (mask.zfill(16), "3FFFFFFF", mode),     # قناع مكمّل 16 خانة
                (mask.lower(), "3fffffff", mode),       # أحرف صغيرة (فيرمويرات قديمة)
            ]
            # وضع لا يشمل 4G أصلاً (2G/3G فقط) سيرفض أي قناع LTE حتماً
            if mode in ("01", "02", "0201"):
                attempts.append((mask, "3FFFFFFF", "0302"))
            seen, last = set(), None
            for m, b, md in attempts:
                if (m, b, md) in seen:
                    continue
                seen.add((m, b, md))
                try:
                    return c.net.set_net_mode(m, b, md)
                except Exception as e:
                    last = e
                    s = str(e)
                    if any(x in s for x in self._AUTH_MARKERS) or "108003" in s:
                        raise
                    if not any(x in s for x in ("100006", "100005", "100002", "Invalid")):
                        # قد يكون الرفض لأن الراديو يعيد التسجيل والرد ضاع —
                        # تحقق من القناع الفعلي قبل إعلان الفشل
                        try:
                            cur = c.net.net_mode().get("LTEBand")
                            if masks_equal(cur, mask):
                                return {"ok": True, "verified": True}
                        except Exception:
                            pass
                        raise
            raise last
        return self._call(f)

    def _blacklist(self, c) -> tuple[list[dict], list[str]]:
        """returns (ssid entries, blocked macs)."""
        d = c.wlan.multi_macfilter_settings_ex()
        ssids = as_list((d.get("Ssids") or {}).get("Ssid"))
        blocked = []
        for s in ssids:
            bl = s.get("wifimacblacklist") or {}
            i = 0
            while f"WifiMacFilterMac{i}" in bl:
                mac = norm_mac(bl.get(f"WifiMacFilterMac{i}"))
                if mac and mac not in blocked:
                    blocked.append(mac)
                i += 1
        return ssids, blocked

    def devices(self) -> list[dict]:
        def f(c):
            lan = {}
            try:
                lan = c.lan.host_info()
            except Exception:
                pass
            try:
                wl = c.wlan.host_list()
            except Exception:
                wl = {}
            try:
                st = c.dhcp.static_addr_info()
            except Exception:
                st = {}
            try:
                _, blocked = self._blacklist(c)
                self.caps["block"] = True
            except Exception:
                blocked = []
                self.caps["block"] = False
            return lan, wl, st, blocked
        lan, wl, st, blocked = self._call(f)
        out: dict[str, dict] = {}
        for h in as_list((lan.get("Hosts") or {}).get("Host")):
            mac = norm_mac(h.get("MacAddress"))
            if not mac:
                continue
            out[mac] = {"mac": mac, "name": h.get("HostName") or h.get("ActualName") or "", "ip": h.get("IpAddress") or "",
                        "iface": h.get("InterfaceType") or "", "active": str(h.get("Active", "1")) != "0", "band": ""}
        for h in as_list((wl.get("Hosts") or {}).get("Host")):
            mac = norm_mac(h.get("MacAddress"))
            freq = str(h.get("Frequency") or "")
            band = "5" if "5" in freq and "2.4" not in freq else ("2.4" if "2.4" in freq else "")
            if mac and mac in out:
                out[mac]["band"] = band
                out[mac]["wifi"] = True
            elif mac:
                out[mac] = {"mac": mac, "name": h.get("HostName") or "", "ip": h.get("IpAddress") or "", "iface": "Wireless",
                            "active": True, "band": band, "wifi": True}
        static = {}
        for h in as_list((st.get("Hosts") or {}).get("Host")):
            mac = norm_mac(h.get("HostHw"))
            if mac:
                static[mac] = {"ip": h.get("HostIp"), "enabled": str(h.get("HostEnabled", "1")) == "1"}
        self.caps["static"] = bool(st) or self.caps.get("static", False)
        for mac in blocked:
            out.setdefault(mac, {"mac": mac, "name": "", "ip": "", "iface": "", "active": False, "band": ""})
        for d in out.values():
            if not d["band"] and re.search("ether|lan", d.get("iface", ""), re.I):
                d["band"] = "cable"
            d["blocked"] = d["mac"] in blocked
            d["static"] = static.get(d["mac"])
        return list(out.values())

    # ---- writes
    def set_block(self, mac: str, name: str, block: bool):
        mac = norm_mac(mac)

        def f(c):
            ssids, blocked = self._blacklist(c)
            names = {}
            for s in ssids:
                bl = s.get("wifimacblacklist") or {}
                i = 0
                while f"WifiMacFilterMac{i}" in bl:
                    names[norm_mac(bl.get(f"WifiMacFilterMac{i}"))] = bl.get(f"wifihostname{i}") or ""
                    i += 1
            new = [m for m in blocked if m != mac]
            if block:
                new.append(mac)
                names[mac] = name or ""
            if len(new) > 16:
                raise RuntimeError("full")
            clients = []
            indexes = [s.get("Index") for s in ssids if s.get("Index") is not None] or ["0"]
            for idx in indexes:
                cl = {"Index": idx, "WifiMacFilterStatus": "2" if new else "0"}
                for i, m in enumerate(new):
                    cl[f"WifiMacFilterMac{i}"] = m
                    cl[f"wifihostname{i}"] = names.get(m, "")
                clients.append(cl)
            return c.wlan.set_multi_macfilter_settings(clients)
        return self._call(f)

    def set_static(self, mac: str, ip: str | None):
        """حجز IP ثابت لجهاز (ip=None لإلغاء الحجز)."""
        mac = norm_mac(mac)

        def f(c):
            st = c.dhcp.static_addr_info()
            hosts = [h for h in as_list((st.get("Hosts") or {}).get("Host")) if norm_mac(h.get("HostHw")) != mac]
            if ip:
                hosts.append({"HostIndex": str(len(hosts) + 1), "HostHw": mac, "HostIp": ip, "HostEnabled": "1"})
            for i, h in enumerate(hosts):
                h["HostIndex"] = str(i + 1)
            return c._session.post_set("dhcp/static-addr-info", {"Hosts": {"Host": hosts}})
        return self._call(f)

    def set_static_bulk(self, pairs: list[tuple[str, str]]):
        """حجز عناوين IP لعدة أجهزة دفعة واحدة."""
        want = {norm_mac(m): ip for m, ip in pairs}

        def f(c):
            st = c.dhcp.static_addr_info()
            hosts = [h for h in as_list((st.get("Hosts") or {}).get("Host")) if norm_mac(h.get("HostHw")) not in want]
            for m, ip in want.items():
                hosts.append({"HostHw": m, "HostIp": ip, "HostEnabled": "1"})
            for i, h in enumerate(hosts):
                h["HostIndex"] = str(i + 1)
            return c._session.post_set("dhcp/static-addr-info", {"Hosts": {"Host": hosts}})
        return self._call(f)

    def dhcp(self) -> dict:
        s = self._call(lambda c: c.dhcp.settings())
        return {"routerIp": s.DhcpIPAddress, "mask": s.DhcpLanNetmask, "start": s.DhcpStartIPAddress,
                "end": s.DhcpEndIPAddress, "lease": s.DhcpLeaseTime, "enabled": bool(s.DhcpStatus)}

    def wifi(self) -> dict:
        d = self._call(lambda c: c.wlan.multi_basic_settings())
        radios = {"2.4": False, "5": False}
        ssid = ""
        for s in as_list((d.get("Ssids") or {}).get("Ssid")):
            rid = "5" if "Radio.2" in str(s.get("ID")) else "2.4"
            if str(s.get("WifiEnable")) == "1":
                radios[rid] = True
                if not ssid:
                    ssid = s.get("WifiSsid") or ""
        return {"radios": radios, "ssid": ssid}

    def set_radio(self, radio: str, on: bool):
        def f(c):
            d = c.wlan.multi_basic_settings()
            ssids = as_list((d.get("Ssids") or {}).get("Ssid"))
            target = "Radio.2" if radio == "5" else "Radio.1"
            changed = []
            for s in ssids:
                if target in str(s.get("ID")) and str(s.get("Index")) in ("0", "5"):
                    s["WifiEnable"] = "1" if on else "0"
                    changed.append(s)
            return c.wlan.set_multi_basic_settings(changed or ssids)
        return self._call(f)

    def set_guest(self, on: bool):
        return self._call(lambda c: c.wlan.wifi_guest_network_switch(on))

    # ---- website blocking (URL filter) — experimental
    # ---- VPN client (L2TP) — تجريبي: واجهة هواوي غير موثّقة
    def vpn_get(self) -> dict:
        def f(c):
            out = {}
            for k, fn in (("l2tp", c.vpn.l2tp_settings), ("status", c.vpn.status), ("feature", c.vpn.feature_switch)):
                try:
                    out[k] = fn()
                except Exception as e:
                    out[k] = {"error": str(e)[:120]}
            return out
        return self._call(f)

    def vpn_set(self, server: str, user: str, password: str, enable: bool = True) -> dict:
        """يملأ إعدادات عميل L2TP الموجودة بنفس أسماء الحقول التي يعيدها الراوتر."""
        from collections import OrderedDict

        def f(c):
            cur = c.vpn.l2tp_settings()
            body = OrderedDict()
            for k, v in cur.items():
                kl = k.lower()
                if isinstance(v, (dict, list)):
                    continue
                if not enable and "enable" in kl:
                    body[k] = "0"
                elif enable and ("enable" in kl or kl in ("status", "switch")):
                    body[k] = "1"
                elif any(x in kl for x in ("lns", "serveraddr", "server_addr", "serverip", "address")) and "local" not in kl:
                    body[k] = server
                elif "user" in kl:
                    body[k] = user
                elif "password" in kl or kl in ("pwd", "passwd"):
                    body[k] = "" if "tunnel" in kl else password
                else:
                    body[k] = v
            if enable and not any(body.get(k) == server for k in body):
                raise RuntimeError("لم يُعرف حقل عنوان خادم L2TP في هذا الراوتر")
            c._session.post_set("vpn/l2tp_settings", body, is_encrypted=True)
            return {"sent": [k for k in body if "pass" not in k.lower()]}
        return self._call(f)

    def url_list(self) -> list[str]:
        d = self._call(lambda c: c.security.url_filter())
        items = as_list(((d.get("urlfilters") or d.get("UrlFilters") or {}).get("urlfilter")) or [])
        out = []
        for it in items:
            v = it.get("value") or it.get("Value") or it.get("url") or ""
            if v:
                out.append(v)
        return out

    def url_set(self, domains: list[str]):
        def f(c):
            c.security.set_url_filter({"urlfilters": {"urlfilter": [{"value": d, "status": "1"} for d in domains]}})
            try:
                fw = c.security.get_firewall_switch()
                from collections import OrderedDict
                body = OrderedDict((k, fw.get(k)) for k in ("FirewallMainSwitch", "FirewallIPFilterSwitch", "FirewallWanPortPingSwitch",
                                                            "firewallurlfilterswitch", "firewallmacfilterswitch") if k in fw)
                if domains:
                    body["FirewallMainSwitch"] = "1"
                body["firewallurlfilterswitch"] = "1" if domains else "0"
                c._session.post_set("security/firewall-switch", body)
            except Exception:
                pass
            return True
        return self._call(f)

    # ---- بأسلوب LTE H-Monitor: هوائي، رسائل، USSD، وبيانات خام للتشخيص ----
    def antenna(self):
        def f(c):
            out = {"supported": False, "type": "", "status": ""}
            for key, fn in (("type", c.device.get_antenna_settings), ("status", c.device.antenna_status)):
                try:
                    d = fn() or {}
                    out["supported"] = True
                    out[key] = str(d.get("antenna_type") or d.get("AntennaType") or d.get("antenna_status") or d)
                except Exception:
                    pass
            return out
        return self._call(f)

    def set_antenna(self, mode):
        from huawei_lte_api.enums.device import AntennaTypeEnum
        m = {"auto": AntennaTypeEnum.AUTO, "internal": AntennaTypeEnum.INTERNAL,
             "external": AntennaTypeEnum.EXTERNAL}.get(str(mode).lower())
        if m is None:
            raise ValueError("وضع هوائي غير معروف")
        return self._call(lambda c: c.device.set_antenna_settings(antenna_type=m))

    def sms_list(self, count=30):
        def f(c):
            d = c.sms.get_sms_list(page=1, read_count=count) or {}
            msgs = d.get("Messages") or {}
            items = msgs.get("Message") if isinstance(msgs, dict) else []
            if isinstance(items, dict):
                items = [items]
            out = []
            for m in items or []:
                out.append({"phone": str(m.get("Phone") or ""), "date": str(m.get("Date") or ""),
                            "content": str(m.get("Content") or ""), "unread": str(m.get("Smstat")) == "0"})
            try:
                cnt = c.sms.sms_count() or {}
            except Exception:
                cnt = {}
            return {"messages": out, "unread": int(num(cnt.get("LocalUnread")) or 0),
                    "total": int(num(cnt.get("LocalInbox")) or len(out))}
        return self._call(f)

    def ussd(self, code):
        import time as _t
        def f(c):
            c.ussd.send(str(code))
            for _ in range(12):
                _t.sleep(1.5)
                try:
                    d = c.ussd.get() or {}
                except Exception:
                    continue
                content = str(d.get("content") or "")
                if content:
                    return {"content": content}
            return {"content": ""}
        return self._call(f)

    def raw(self, what):
        eps = {"signal": "device/signal", "netmode": "net/net-mode", "cellinfo": "net/cell-info",
               "sec-cell": "device/sec-cell-info", "ca": "net/ca-scell-info",
               "traffic": "monitoring/traffic-statistics", "plmn": "net/current-plmn"}
        ep = eps.get(str(what))
        if not ep:
            raise ValueError("قسم غير معروف")
        return self._call(lambda c: c.monitoring._session.get(ep))

    def reboot(self):
        from huawei_lte_api.enums.device import ControlModeEnum
        return self._call(lambda c: c.device.set_control(ControlModeEnum.REBOOT))


# ---------------------------------------------------------------- demo router
def huawei_login_probe(url: str, user: str, pw: str) -> dict:
    """فحص دخول تشخيصي لراوتر هواوي: محاولة واحدة فقط + قراءة حالة الدخول.

    لا يتكرر تلقائياً ولا يمرّ عبر قاطع المحاولات، ليُستخدم عند الحاجة فقط.
    يرجع رمز الرفض الصريح من الراوتر (108006/108007/…) وحالة الدخول قبل المحاولة.
    """
    from huawei_lte_api.Connection import Connection
    from huawei_lte_api.Client import Client
    out = {"reachable": False, "state": None, "state_error": "", "login": None, "code": "", "error": "",
           "nr_lock": None, "nr_lock_code": "", "nr_lock_detail": ""}
    full = url if str(url).startswith("http") else "http://" + str(url)
    if not full.endswith("/"):
        full += "/"
    conn = None
    try:
        conn = Connection(full, username=user or "admin", password=pw or "", timeout=8)
        out["reachable"] = True
        cli = Client(conn)
        try:
            st = cli.user.state_login()
            if isinstance(st, dict):
                out["state"] = {k: str(v) for k, v in st.items()}
        except Exception as e:
            out["state_error"] = ("%s: %s" % (type(e).__name__, e))[:200]
        try:
            cli.device.information()
            out["login"] = True
            # فحوص قراءة فقط: ماذا يدعم الفيرموير فعلاً (قفل 5G، معلومات الخلية والدمج)؟
            probes = {}
            detail = {}
            for ep, key in (("net/lock-freq", "nr_lock"), ("net/cell-info", "cell_info"),
                            ("net/lte-band-info", "lte_band_info"), ("device/sec-cell-info", "sec_cell_info"),
                            ("net/ca-scell-info", "ca_scell_info")):
                try:
                    d = cli.monitoring._session.get(ep)
                    probes[key] = True
                    detail[key] = str(d)[:300]
                except Exception as e:
                    probes[key] = False
                    m = re.search(r"(\d{6})", str(e))
                    detail[key] = (m.group(1) if m else type(e).__name__)
            out["probes"] = probes
            out["probe_detail"] = detail
            out["nr_lock"] = probes.get("nr_lock")
            out["nr_lock_detail"] = detail.get("nr_lock", "")
        except Exception as e:
            out["login"] = False
            m = re.search(r"(\d{6})", str(e))
            out["code"] = m.group(1) if m else ""
            out["error"] = ("%s: %s" % (type(e).__name__, e))[:200]
    except Exception as e:
        out["error"] = ("%s: %s" % (type(e).__name__, e))[:200]
    finally:
        try:
            if conn:
                conn.close()
        except Exception:
            pass
    return out


class DemoRouter:

    """راوتر محاكى بقراءات واقعية — للتجربة وللاختبار."""
    family = "huawei"
    ALLOWED = [1, 3, 5, 7, 8, 20, 28, 32, 34, 38, 39, 40, 41, 42, 43]
    PROF = {
        1: dict(nr=True, nrSinr=25, nrRsrp=-78, nrRsrq=-10, nrBw=100, sinr=14, rsrp=-62, rsrq=-10, bw=20),
        3: dict(nr=True, nrSinr=22, nrRsrp=-80, nrRsrq=-11, nrBw=100, sinr=16, rsrp=-70, rsrq=-11, bw=20),
        7: dict(nr=True, nrSinr=18, nrRsrp=-86, nrRsrq=-12, nrBw=100, sinr=12, rsrp=-78, rsrq=-12, bw=15),
        41: dict(nr=True, nrSinr=16, nrRsrp=-88, nrRsrq=-13, nrBw=80, sinr=9, rsrp=-84, rsrq=-13, bw=20),
        40: dict(nr=True, nrSinr=15, nrRsrp=-90, nrRsrq=-14, nrBw=60, sinr=8, rsrp=-85, rsrq=-14, bw=20),
        8: dict(sinr=20, rsrp=-68, rsrq=-10, bw=10), 5: dict(sinr=17, rsrp=-72, rsrq=-11, bw=5),
        28: dict(sinr=15, rsrp=-80, rsrq=-12, bw=10), 38: dict(sinr=10, rsrp=-92, rsrq=-15, bw=15),
        42: dict(sinr=11, rsrp=-90, rsrq=-15, bw=20), 32: dict(sinr=9, rsrp=-95, rsrq=-16, bw=10),
        39: dict(sinr=7, rsrp=-98, rsrq=-17, bw=10),
    }

    def __init__(self, *a, **k):
        self.default = mask_from_bands(self.ALLOWED)
        self.mask = self.default
        self.blocked: dict[str, str] = {}
        self.static: dict[str, str] = {"F0:B4:29:BB:CC:06": "192.168.8.50"}
        self.radios = {"2.4": True, "5": True}
        self.caps = {"signal": True, "bands": True, "block": True, "static": True, "wifi": True, "reboot": True, "urlfilter": True,
                     "limits": True, "vpn": True, "schedule": True}
        self.lock = threading.RLock()
        self.t0 = time.time()
        self.vpn = {"server": "", "enabled": False}
        self.limits: dict[str, dict] = {"1A:2B:3C:4D:5E:07": {"down": 5.0, "up": 1.0}}
        self.schedules: dict[str, dict] = {}
        self.devs = [
            ("A4:50:46:11:22:01", "DESKTOP-F3FC23C", "192.168.8.101", "Ethernet", "cable"),
            ("B2:9F:1A:33:44:02", "Z2474", "192.168.8.112", "Wireless", "5"),
            ("C0:EE:FB:55:66:03", "mdkosimuddin-Ahamed-s-A13", "192.168.8.120", "Wireless", "2.4"),
            ("D8:55:A3:77:88:04", "V2332", "192.168.8.131", "Wireless", "5"),
            ("E4:A7:C5:99:AA:05", "iPhone-Admin", "192.168.8.140", "Wireless", "5"),
            ("F0:B4:29:BB:CC:06", "HP-LaserJet-M404", "192.168.8.50", "Ethernet", "cable"),
            ("1A:2B:3C:4D:5E:07", "Redmi-Note-12", "192.168.8.161", "Wireless", "2.4"),
            ("2C:3D:4E:5F:60:08", "LAPTOP-TEACHER2", "192.168.8.170", "Wireless", "5"),
        ]

    def connect(self): return True
    def close(self): pass

    def _eff(self):
        bands = bands_from_mask(self.mask)
        if len(bands) >= len(self.ALLOWED) - 1:
            return 1
        best, bs = None, -2
        for b in bands:
            p = self.PROF.get(b)
            if not p:
                continue
            s = score_band({"ok": True, "has5g": p.get("nr"), "nrSinr": p.get("nrSinr"), "nrRsrp": p.get("nrRsrp"),
                            "sinr": p["sinr"], "rsrp": p["rsrp"], "lteBw": p["bw"]})
            if s > bs:
                best, bs = b, s
        return best

    def info(self):
        return {"model": "5G CPE Pro (H112-372)", "sw": "11.0.1.2(H200SP11C00)", "hw": "VER.A", "family": "huawei",
                "name": "Huawei 5G CPE Pro"}

    def status(self):
        b = self._eff()
        p = self.PROF.get(b) if b else None
        j = lambda x, d=1.0: None if x is None else round(x + random.uniform(-d, d), 1)
        ph = (time.time() / 1) % 22
        burst = (1 - ph / 3.5) if ph < 3.5 else 0
        cap = (420 if p and p.get("nr") else 90) if p else 0
        dl = (5 + random.random() * 7 + burst * (cap - 20)) if p else 0
        r = {"t": time.time(), "lteBand": b, "lteBw": p["bw"] if p else None,
             "rsrp": j(p["rsrp"]) if p else None, "rsrq": p["rsrq"] if p else None, "sinr": j(p["sinr"]) if p else None,
             "nrRsrp": j(p["nrRsrp"]) if p and p.get("nr") else None, "nrRsrq": p.get("nrRsrq") if p and p.get("nr") else None,
             "nrSinr": j(p["nrSinr"]) if p and p.get("nr") else None, "nrBw": p.get("nrBw") if p and p.get("nr") else None,
             "nrArfcn": 636660 if p and p.get("nr") else None, "nr": "n78" if p and p.get("nr") else "",
             "connected": bool(p), "signalIcon": 5 if p else 0, "dl": dl, "ul": dl / 6,
             "uptime": int(time.time() - self.t0) + 52300, "monthDl": 412.6e9, "monthUl": 38.2e9,
             "lteMask": self.mask, "netMode": "00", "netBand": "3FFFFFFF", "operator": "zain KSA",
             "cellId": 1234567, "enbId": 4822, "sector": 135, "pci": 231, "earfcn": 1850, "plmn": "42004", "tac": "12345",
             "lteUlBw": p["bw"] if p else None, "rssi": -51, "dlFreq": "1850MHz", "ulFreq": "1755MHz",
             "wanIp": "10.24.8.15", "netType": "101"}
        r["has5g"] = r["nrRsrp"] is not None
        return r

    def allowed_bands(self):
        return list(self.ALLOWED), self.default

    def set_lte_mask(self, mask):
        time.sleep(0.3)
        self.mask = mask.upper()

    def vpn_get(self):
        return {"l2tp": {"Enable": "1" if self.vpn["enabled"] else "0", "LnsAddr": self.vpn["server"], "UserName": "vpn"}, "status": {"Status": "Connected" if self.vpn["enabled"] else "Disconnected"}}

    def vpn_set(self, server, user, password, enable=True):
        self.vpn = {"server": server if enable else "", "enabled": bool(enable)}
        return {"sent": ["Enable", "LnsAddr", "UserName"]}

    def set_limit(self, ip, mac, down, up):
        mac = norm_mac(mac)
        if down or up:
            self.limits[mac] = {"down": float(down or 0) or None, "up": float(up or 0) or None}
        else:
            self.limits.pop(mac, None)

    def usage_snapshot(self):
        """عدادات بايت تراكمية لكل جهاز (محاكاة للعرض والاختبار)."""
        import random as _r
        if not hasattr(self, "_usage"):
            self._usage = {}
        for mac, name, ip, iface, band in self.devs:
            self._usage[ip] = self._usage.get(ip, 0) + _r.randint(0, 5 * 1024 * 1024)
        return dict(self._usage)

    def set_schedule(self, macs, start, end, days, sid):
        self.schedules[sid] = {"macs": list(macs), "start": start, "end": end, "days": list(days)}

    def remove_schedule(self, sid):
        self.schedules.pop(sid, None)

    def router_clock(self):
        lt = time.localtime()
        return {"time": time.strftime("%H:%M:%S", lt), "date": time.strftime("%Y-%m-%d", lt), "tz": "demo"}

    def devices(self):
        out = []
        for mac, name, ip, iface, band in self.devs:
            out.append({"mac": mac, "name": name, "ip": self.static.get(mac, ip), "iface": iface, "band": band,
                        "active": mac not in self.blocked, "wifi": band in ("2.4", "5"), "blocked": mac in self.blocked,
                        "static": {"ip": self.static[mac], "enabled": True} if mac in self.static else None,
                        "limit": self.limits.get(mac)})
        return out

    def set_block(self, mac, name, block):
        mac = norm_mac(mac)
        if block:
            if len(self.blocked) >= 16:
                raise RuntimeError("full")
            self.blocked[mac] = name
        else:
            self.blocked.pop(mac, None)

    def set_static_bulk(self, pairs):
        for m, ip in pairs:
            self.static[norm_mac(m)] = ip

    def set_static(self, mac, ip):
        mac = norm_mac(mac)
        if ip:
            self.static[mac] = ip
        else:
            self.static.pop(mac, None)

    def dhcp(self):
        return {"routerIp": "192.168.8.1", "mask": "255.255.255.0", "start": "192.168.8.100", "end": "192.168.8.200",
                "lease": 86400, "enabled": True}

    def wifi(self):
        return {"radios": dict(self.radios), "ssid": "DAR_MEN"}

    def set_radio(self, radio, on):
        self.radios[radio] = bool(on)

    def set_guest(self, on):
        pass

    def antenna(self):
        return {"supported": True, "type": getattr(self, "_antenna", "auto"), "status": "تجريبي"}

    def set_antenna(self, mode):
        self._antenna = str(mode)
        return True

    def sms_list(self, count=30):
        return {"messages": [
            {"phone": "zain", "date": "2026-12-11 09:12:00", "content": "تم تجديد باقتك بنجاح. المتبقي 180GB.", "unread": True},
            {"phone": "700", "date": "2026-12-10 18:40:00", "content": "رمز التحقق الخاص بك هو 482913", "unread": False}],
            "unread": 1, "total": 2}

    def ussd(self, code):
        return {"content": "رصيدك المتبقي: 180GB — صالح حتى 2027-01-09 (تجريبي)"}

    def raw(self, what):
        return {"demo": True, "section": what, "signal": {"rsrp": "-70dBm", "sinr": "16dB", "band": "3"}}

    def reboot(self):

        self.t0 = time.time()
        self.mask = self.default  # إعادة التشغيل في بعض الراوترات تُرجع الترددات للتلقائي — يختبر التثبيت الدائم

    def url_list(self):
        return list(getattr(self, "_urls", ["tiktok.com"]))

    def url_set(self, domains):
        self._urls = list(domains)

    def speed_sample(self):
        b = self._eff()
        p = self.PROF.get(b) if b else None
        if not p:
            return 0.0
        return round((300 + random.random() * 120) if p.get("nr") else (55 + random.random() * 30), 1)


# ---------------------------------------------------------------- any other router
class BasicRouter:
    """وضع أساسي لأي راوتر من أي شركة: تعرّف، صفحة الدخول، الأجهزة عبر مسح الشبكة، فحص الإنترنت."""
    family = "other"

    def __init__(self, url, username="", password="", label=""):
        self.url = url if url.endswith("/") else url + "/"
        self.label = label
        self.caps = {"signal": False, "bands": False, "block": False, "static": False, "wifi": False, "reboot": False}
        self._devs, self._devs_t = [], 0
        self.lock = threading.RLock()

    def connect(self):
        host = re.sub(r"^https?://", "", self.url).strip("/").split("/")[0]
        info = identify(host)
        if not info:
            raise ConnectionError("لا يوجد اتصال بالراوتر على " + host)
        self.label = info.get("label") or host
        self.brand = info.get("brand") or ""
        return True

    def close(self): pass

    def info(self):
        return {"model": self.label, "sw": "", "hw": "", "family": "other", "name": self.label or "راوتر"}

    def status(self):
        ok = internet_ok()
        return {"t": time.time(), "connected": ok, "has5g": False, "signalIcon": 0, "dl": None, "ul": None, "uptime": None,
                "monthDl": None, "monthUl": None, "lteBand": None, "lteMask": "", "operator": "", "nr": "",
                "rsrp": None, "rsrq": None, "sinr": None, "nrRsrp": None, "nrRsrq": None, "nrSinr": None, "lteBw": None, "nrBw": None}

    def allowed_bands(self):
        return [], ""

    def devices(self):
        with self.lock:
            if time.time() - self._devs_t > 25:
                self._devs = lan_scan()
                self._devs_t = time.time()
            return [dict(d) for d in self._devs]

    def dhcp(self):
        return None

    def _no(self, *a, **k):
        raise RuntimeError("unsupported")
    set_lte_mask = set_block = set_static = set_static_bulk = set_radio = set_guest = reboot = url_set = _no

    def url_list(self):
        raise RuntimeError("unsupported")

    def wifi(self):
        return {"radios": {}, "ssid": ""}


def make_router(cfg: dict):
    url = (cfg.get("router_url") or "").strip()
    if url.lower() in ("demo", "demo://", "تجربة"):
        return DemoRouter()
    if not url.startswith("http"):
        url = "http://" + url
    fam = cfg.get("router_family") or "huawei"
    if fam == "mikrotik":
        from routers_extra import MikroTikRouter
        host = re.sub(r"^https?://", "", url).strip("/").split("/")[0]
        h, _, port = host.partition(":")
        return MikroTikRouter(h, cfg.get("router_user") or "admin", cfg.get("router_pass") or "", int(port) if port.isdigit() and port != "80" else 8728)
    if fam == "tplink":
        from routers_extra import TPLinkRouter
        return TPLinkRouter(url, cfg.get("router_user") or "admin", cfg.get("router_pass") or "")
    if fam != "huawei":
        return BasicRouter(url, label=cfg.get("router_label") or "")
    return HuaweiRouter(url, cfg.get("router_user") or "admin", cfg.get("router_pass") or "")
