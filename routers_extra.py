"""
مركز الشبكة — تعريفات راوترات إضافية
• MikroTik (RouterOS 6/7 عبر منفذ API 8728): الأجهزة، IP ثابت، حظر، حدود سرعة لكل جهاز،
  Hotspot (مستخدمون وكروت للنت كافيه)، الجلسات النشطة، حجب مواقع عبر DNS، إعادة تشغيل.
• TP-Link (Archer وغيرها عبر tplinkrouterc6u): الحالة، الأجهزة، الواي فاي، إعادة التشغيل.
"""
from __future__ import annotations

import random
import re
import string
import threading
import time

from router import as_list, internet_ok, norm_mac

NC = "NetCenter"
ROS_DAYS = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"]


def _rand(n, chars=string.ascii_lowercase + string.digits):
    return "".join(random.SystemRandom().choice(chars) for _ in range(n))


def parse_rate(v) -> float | None:
    """'10M' / '512k' / '1000000' → Mbps"""
    if v in (None, "", "0"):
        return None
    s = str(v).strip().lower()
    m = re.match(r"^([\d.]+)\s*([kmg]?)", s)
    if not m:
        return None
    n = float(m.group(1))
    return round(n / 1000 if m.group(2) == "k" else n * 1000 if m.group(2) == "g" else n if m.group(2) == "m" else n / 1e6, 2)


def fmt_uptime(h: int) -> str:
    """ساعات → صيغة RouterOS"""
    return f"{int(h)}h" if h else ""


# ======================================================================== MikroTik
class MikroTikRouter:
    family = "mikrotik"

    def __init__(self, host: str, username: str, password: str, port: int = 8728):
        self.host = host
        self.username = username or "admin"
        self.password = password or ""
        self.port = port
        self.api = None
        self.lock = threading.RLock()
        self.caps = {"signal": False, "bands": False, "block": True, "static": True, "wifi": False, "reboot": True,
                     "urlfilter": True, "limits": True, "schedule": True}
        self._wan = None

    # ---- session
    def connect(self):
        import librouteros
        self.close()
        self.api = librouteros.connect(self.host, self.username, self.password, port=self.port, timeout=8)
        return True

    def close(self):
        try:
            if self.api is not None:
                self.api.close()
        except Exception:
            pass
        self.api = None

    def _run(self, fn):
        with self.lock:
            if self.api is None:
                self.connect()
            try:
                return fn(self.api)
            except (ConnectionError, OSError, EOFError):
                self.connect()
                return fn(self.api)

    def _p(self, a, *path):
        return a.path(*path)

    # ---- reads
    def info(self) -> dict:
        def f(a):
            r = next(iter(self._p(a, "system", "resource")), {})
            ident = next(iter(self._p(a, "system", "identity")), {})
            return r, ident
        r, ident = self._run(f)
        board = r.get("board-name") or "RouterOS"
        return {"model": board, "sw": "RouterOS " + str(r.get("version", "")), "hw": r.get("architecture-name", ""), "family": "mikrotik",
                "name": f"MikroTik {board}" + (f" — {ident.get('name')}" if ident.get("name") else ""),
                "cpu": r.get("cpu-load"), "mem_free": r.get("free-memory"), "mem_total": r.get("total-memory")}

    def _wan_iface(self, a):
        if self._wan:
            return self._wan
        try:
            for rt in self._p(a, "ip", "route"):
                if rt.get("dst-address") == "0.0.0.0/0" and rt.get("active", True):
                    g = str(rt.get("immediate-gw") or rt.get("gateway") or "")
                    if "%" in g:
                        self._wan = g.split("%")[-1]
                        return self._wan
                    gw = rt.get("vrf-interface") or rt.get("gateway-status", "")
                    m = re.search(r"via\s+(\S+)", str(gw))
                    if m:
                        self._wan = m.group(1)
                        return self._wan
        except Exception:
            pass
        self._wan = "ether1"
        return self._wan

    def status(self) -> dict:
        def f(a):
            res = next(iter(self._p(a, "system", "resource")), {})
            wan = self._wan_iface(a)
            tr = {}
            try:
                tr = next(iter(a("/interface/monitor-traffic", interface=wan, once=True)), {})
            except Exception:
                pass
            return res, tr
        res, tr = self._run(f)
        up = res.get("uptime", "")
        secs = 0
        for n, u in re.findall(r"(\d+)([wdhms])", str(up)):
            secs += int(n) * {"w": 604800, "d": 86400, "h": 3600, "m": 60, "s": 1}[u]
        return {"t": time.time(), "connected": internet_ok(2), "has5g": False, "signalIcon": 0,
                "dl": (tr.get("rx-bits-per-second") or 0) / 1e6, "ul": (tr.get("tx-bits-per-second") or 0) / 1e6,
                "uptime": secs, "monthDl": None, "monthUl": None, "lteBand": None, "lteMask": "", "operator": "",
                "nr": "", "rsrp": None, "rsrq": None, "sinr": None, "nrRsrp": None, "nrRsrq": None, "nrSinr": None, "lteBw": None, "nrBw": None,
                "cpu": res.get("cpu-load"), "memUsed": round((1 - (res.get("free-memory") or 0) / max(1, res.get("total-memory") or 1)) * 100)}

    def allowed_bands(self):
        return [], ""

    def devices(self) -> list[dict]:
        def f(a):
            leases = list(self._p(a, "ip", "dhcp-server", "lease"))
            arp = list(self._p(a, "ip", "arp"))
            blocked = {norm_mac(r.get("src-mac-address")) for r in self._p(a, "ip", "firewall", "filter")
                       if str(r.get("comment", "")).startswith(NC + ":block")}
            limits = {str(q.get("target", "")).split("/")[0]: q for q in self._p(a, "queue", "simple") if str(q.get("name", "")).startswith("NC-")}
            wifi = set()
            for path in (("interface", "wireless", "registration-table"), ("interface", "wifi", "registration-table")):
                try:
                    for r in self._p(a, *path):
                        wifi.add(norm_mac(r.get("mac-address")))
                except Exception:
                    pass
            return leases, arp, blocked, limits, wifi
        leases, arp, blocked, limits, wifi = self._run(f)
        out = {}
        for l in leases:
            mac = norm_mac(l.get("mac-address"))
            if not mac:
                continue
            ip = l.get("address") or l.get("active-address") or ""
            out[mac] = {"mac": mac, "name": l.get("host-name") or l.get("comment") or "", "ip": ip, "iface": "",
                        "active": l.get("status") == "bound", "band": "wifi" if mac in wifi else "",
                        "static": None if l.get("dynamic", True) else {"ip": ip, "enabled": not l.get("disabled", False)}}
        for r in arp:
            mac = norm_mac(r.get("mac-address"))
            if mac and mac not in out and r.get("address"):
                out[mac] = {"mac": mac, "name": "", "ip": r.get("address"), "iface": r.get("interface", ""), "active": not r.get("invalid", False),
                            "band": "wifi" if mac in wifi else "", "static": None}
        for mac in blocked:
            out.setdefault(mac, {"mac": mac, "name": "", "ip": "", "iface": "", "active": False, "band": "", "static": None})
        for d in out.values():
            d["blocked"] = d["mac"] in blocked
            d["wifi"] = d["band"] == "wifi"
            q = limits.get(d["ip"])
            if q:
                up, down = (str(q.get("max-limit", "0/0")) + "/0").split("/")[:2]
                d["limit"] = {"up": parse_rate(up), "down": parse_rate(down)}
        return list(out.values())

    def dhcp(self) -> dict | None:
        def f(a):
            nets = list(self._p(a, "ip", "dhcp-server", "network"))
            pools = list(self._p(a, "ip", "pool"))
            return nets, pools
        nets, pools = self._run(f)
        n = nets[0] if nets else {}
        rng = str((pools[0] if pools else {}).get("ranges", "")).split(",")[0]
        start, _, end = rng.partition("-")
        bits = int(str(n.get("address", "0/24")).split("/")[-1] or 24)
        mask = ".".join(str((0xFFFFFFFF << (32 - bits) >> i) & 255) for i in (24, 16, 8, 0))
        return {"routerIp": n.get("gateway", ""), "mask": mask, "start": start, "end": end or start, "lease": None, "enabled": bool(nets)}

    def wifi(self) -> dict:
        return {"radios": {}, "ssid": ""}

    # ---- writes
    def set_static(self, mac, ip):
        mac = norm_mac(mac)

        def f(a):
            P = self._p(a, "ip", "dhcp-server", "lease")
            cur = [l for l in P if norm_mac(l.get("mac-address")) == mac]
            if not ip:
                for l in cur:
                    if not l.get("dynamic", True):
                        P.remove(l[".id"])
                return True
            if cur and cur[0].get("dynamic", True):
                a("/ip/dhcp-server/lease/make-static", **{".id": cur[0][".id"]})
                cur = [l for l in P if norm_mac(l.get("mac-address")) == mac]
            if cur:
                P.update(**{".id": cur[0][".id"], "address": ip, "comment": NC})
            else:
                srv = next(iter(self._p(a, "ip", "dhcp-server")), {}).get("name", "all")
                P.add(**{"mac-address": mac, "address": ip, "server": srv, "comment": NC})
            return True
        return self._run(f)

    def set_static_bulk(self, pairs):
        for m, ip in pairs:
            self.set_static(m, ip)

    def set_block(self, mac, name, block):
        mac = norm_mac(mac)

        def f(a):
            P = self._p(a, "ip", "firewall", "filter")
            for r in list(P):
                if str(r.get("comment", "")) == f"{NC}:block:{mac}":
                    P.remove(r[".id"])
            if block:
                first = next(iter(P), None)
                kw = {"chain": "forward", "src-mac-address": mac, "action": "drop", "comment": f"{NC}:block:{mac}"}
                if first:
                    kw["place-before"] = first[".id"]
                P.add(**kw)
                # يقطع الاتصالات الحالية فوراً
                try:
                    for l in self._p(a, "ip", "dhcp-server", "lease"):
                        if norm_mac(l.get("mac-address")) == mac and l.get("address"):
                            for c in self._p(a, "ip", "firewall", "connection"):
                                if str(c.get("src-address", "")).split(":")[0] == l["address"]:
                                    self._p(a, "ip", "firewall", "connection").remove(c[".id"])
                except Exception:
                    pass
            return True
        return self._run(f)

    def set_limit(self, ip, mac, down_mbps, up_mbps):
        """حد سرعة لجهاز (0 أو None = بلا حد)."""
        def f(a):
            Q = self._p(a, "queue", "simple")
            name = "NC-" + norm_mac(mac).replace(":", "")
            for q in list(Q):
                if q.get("name") == name or str(q.get("target", "")).split("/")[0] == ip and str(q.get("name", "")).startswith("NC-"):
                    Q.remove(q[".id"])
            if down_mbps or up_mbps:
                up = f"{int(float(up_mbps or 0) * 1000)}k" if up_mbps else "0"
                down = f"{int(float(down_mbps or 0) * 1000)}k" if down_mbps else "0"
                Q.add(name=name, target=f"{ip}/32", **{"max-limit": f"{up}/{down}", "comment": NC})
            return True
        return self._run(f)

    def usage_snapshot(self):
        """عدادات بايت تراكمية لكل IP من محاسبة RouterOS (تُفعّل تلقائياً)."""
        def f(a):
            try:
                self._p(a, "ip", "accounting").set(enabled="yes")
            except Exception:
                pass
            out = {}
            try:
                for s in self._p(a, "ip", "accounting", "snapshot"):
                    b = int(s.get("bytes", 0) or 0)
                    for side in ("src-address", "dst-address"):
                        ip = str(s.get(side, "")).split(":")[0]
                        if ip.startswith(("10.", "192.168.", "172.")):
                            out[ip] = out.get(ip, 0) + b
                            break
            except Exception:
                pass
            return out
        return self._run(f)

    def url_list(self):
        def f(a):
            return sorted({r.get("name") for r in self._p(a, "ip", "dns", "static") if str(r.get("comment", "")) == NC + ":url" and r.get("name")})
        return self._run(f)

    def url_set(self, domains):
        def f(a):
            P = self._p(a, "ip", "dns", "static")
            for r in list(P):
                if str(r.get("comment", "")) == NC + ":url":
                    P.remove(r[".id"])
            for d in domains:
                P.add(name=d, address="0.0.0.0", comment=NC + ":url")
                P.add(regexp=r".*\." + re.escape(d) + "$", address="0.0.0.0", comment=NC + ":url")
            return True
        return self._run(f)

    def reboot(self):
        def f(a):
            try:
                a("/system/reboot")
            except Exception:
                pass
            return True
        r = self._run(f)
        self.api = None
        return r

    def set_lte_mask(self, *a, **k):
        raise RuntimeError("unsupported")
    set_radio = set_guest = set_lte_mask

    # ---- جدولة استخدام الأجهزة (تُنفَّذ داخل الراوتر وتعمل حتى مع إغلاق البرنامج)
    def set_schedule(self, macs, start, end, days, sid):
        """يسمح بالإنترنت داخل النافذة فقط: قاعدتا accept بوقت الجدول ثم drop دائم للجهاز.
        الفترات التي تعبر منتصف الليل تُقسَّم إلى قاعدتي accept (الثانية لليوم التالي)."""
        macs = [norm_mac(m) for m in macs]
        days = list(days) if days else ROS_DAYS[:]  # كل الأيام
        cmt = f"{NC}:sched:{sid}"

        def segs():
            if end > start:  # نافذة عادية داخل اليوم
                yield start, end, days
            else:  # تعبر منتصف الليل
                yield start, "23:59:59", days
                yield "00:00", end, [ROS_DAYS[(ROS_DAYS.index(d) + 1) % 7] for d in days]

        def f(a):
            P = self._p(a, "ip", "firewall", "filter")
            for r in list(P):
                if str(r.get("comment", "")).startswith(cmt):
                    P.remove(r[".id"])
            first = next(iter(P), None)

            def add(**kw):
                if first:
                    kw["place-before"] = first[".id"]
                P.add(**kw)

            for mac in macs:
                for n, (t0, t1, ds) in enumerate(segs(), 1):
                    add(chain="forward", **{"src-mac-address": mac, "action": "accept",
                                            "time": f"{t0}-{t1},{','.join(ds)}", "comment": f"{cmt}:a{n}:{mac}"})
                add(chain="forward", **{"src-mac-address": mac, "action": "drop", "comment": f"{cmt}:d:{mac}"})
            return True
        return self._run(f)

    def remove_schedule(self, sid):
        cmt = f"{NC}:sched:{sid}"

        def f(a):
            P = self._p(a, "ip", "firewall", "filter")
            for r in list(P):
                if str(r.get("comment", "")).startswith(cmt):
                    P.remove(r[".id"])
            return True
        return self._run(f)

    def router_clock(self) -> dict:
        def f(a):
            c = next(iter(self._p(a, "system", "clock")), {})
            return {"time": c.get("time", ""), "date": c.get("date", ""), "tz": c.get("time-zone-name", "")}
        return self._run(f)


# ======================================================================== TP-Link
class TPLinkRouter:
    family = "tplink"

    def __init__(self, url, username, password):
        self.url = url.rstrip("/")
        self.username = username or "admin"
        self.password = password or ""
        self.r = None
        self.lock = threading.RLock()
        self.caps = {"signal": False, "bands": False, "block": False, "static": False, "wifi": True, "reboot": True, "urlfilter": False}
        self._st, self._t = None, 0

    def connect(self):
        from tplinkrouterc6u import TplinkRouterProvider
        self.r = TplinkRouterProvider.get_client(self.url, self.password, self.username, verify_ssl=False, timeout=15)
        self.r.authorize()
        return True

    def close(self):
        try:
            if self.r:
                self.r.logout()
        except Exception:
            pass
        self.r = None

    def _status(self):
        with self.lock:
            if self._st is not None and time.time() - self._t < 5:
                return self._st
            if self.r is None:
                self.connect()
            try:
                st = self.r.get_status()
            except Exception:
                self.connect()
                st = self.r.get_status()
            self._st, self._t = st, time.time()
            return st

    def info(self):
        model = ""
        try:
            fw = self.r.get_firmware() if self.r else None
            model = getattr(fw, "model", "") or ""
        except Exception:
            pass
        return {"model": model or "TP-Link", "sw": "", "hw": "", "family": "tplink", "name": "TP-Link " + (model or "")}

    def status(self):
        st = self._status()
        g = lambda k: getattr(st, k, None)
        return {"t": time.time(), "connected": bool(g("internet_status") in ("connected", True) or internet_ok(2)), "has5g": False, "signalIcon": 0,
                "dl": (g("clients_down_speed") or 0) * 8 / 1e6 if g("clients_down_speed") else None,
                "ul": (g("clients_up_speed") or 0) * 8 / 1e6 if g("clients_up_speed") else None,
                "uptime": g("wan_ipv4_uptime"), "monthDl": None, "monthUl": None, "lteBand": None, "lteMask": "", "operator": "",
                "nr": "", "rsrp": None, "rsrq": None, "sinr": None, "nrRsrp": None, "nrRsrq": None, "nrSinr": None, "lteBw": None, "nrBw": None,
                "cpu": round((g("cpu_usage") or 0) * 100) if g("cpu_usage") is not None else None,
                "memUsed": round((g("mem_usage") or 0) * 100) if g("mem_usage") is not None else None}

    def allowed_bands(self):
        return [], ""

    def devices(self):
        st = self._status()
        out = []
        for d in getattr(st, "devices", []) or []:
            t = str(getattr(d, "type", "") or "")
            band = "5" if "5G" in t or "5g" in t else "2.4" if "2G" in t or "2g" in t else "cable" if "wired" in t.lower() else ""
            out.append({"mac": norm_mac(str(getattr(d, "macaddr", "") or "")), "name": getattr(d, "hostname", "") or "", "ip": str(getattr(d, "ipaddr", "") or ""),
                        "iface": t, "active": bool(getattr(d, "active", True)), "band": band, "wifi": band in ("2.4", "5"), "blocked": False, "static": None})
        return [x for x in out if x["mac"]]

    def dhcp(self):
        try:
            v4 = self.r.get_ipv4_status()
            return {"routerIp": str(getattr(v4, "lan_ipv4_ipaddr", "") or ""), "mask": str(getattr(v4, "lan_ipv4_netmask", "") or ""),
                    "start": "", "end": "", "lease": None, "enabled": bool(getattr(v4, "lan_ipv4_dhcp_enable", True))}
        except Exception:
            return None

    def wifi(self):
        st = self._status()
        return {"radios": {"2.4": bool(getattr(st, "wifi_2g_enable", False)), "5": bool(getattr(st, "wifi_5g_enable", False))}, "ssid": ""}

    def set_radio(self, radio, on):
        from tplinkrouterc6u import Connection
        with self.lock:
            self.r.set_wifi(Connection.HOST_5G if radio == "5" else Connection.HOST_2G, bool(on))
            self._st = None

    def reboot(self):
        with self.lock:
            self.r.reboot()
            self.r = None

    def _no(self, *a, **k):
        raise RuntimeError("unsupported")
    set_lte_mask = set_block = set_static = set_static_bulk = set_guest = url_set = _no

    def url_list(self):
        raise RuntimeError("unsupported")
