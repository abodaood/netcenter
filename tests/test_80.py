"""اختبارات 8.0 — مقاومة 403 ولوحة المؤشرات. تشغيل: python tests/test_80.py"""
import os, sys, tempfile
os.environ.setdefault("NETCENTER_ROUTER", "demo")
os.environ.setdefault("NETCENTER_DATA", tempfile.mkdtemp(prefix="nc-test8-"))
os.environ.setdefault("NETCENTER_PIN", "1234")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import netcenter as NC
import router as R


def test_bundled_vpn_profiles():
    out, ovpn = NC._bundled_vpn_profiles()
    assert len(out) >= 4, out
    assert all(x["ovpn"] and x["ip"] in ovpn for x in out)
    assert any(x["cc"] == "JP" for x in out)


def test_vpngate_parse():
    raw = "*vpn_servers\n#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,Uptime,TotalUsers,TotalTraffic,LogType,Operator,Message,OpenVPN_ConfigData_Base64\n" \
          "h1,1.2.3.4,100,20,50000000,Japan,JP,10,3600000,5,100,2weeks,op,msg,QUJD\n*"
    out, ovpn = NC._vpngate_parse(raw)
    assert len(out) == 1 and out[0]["cc"] == "JP" and ovpn["1.2.3.4"] == "QUJD"


def test_cellmapper_url():
    u = NC.cellmapper_url("42004", {"lat": 24.69, "lon": 46.72})
    assert "MCC=420" in u and "MNC=04" in u and "cellmapper" in u
    assert NC.cellmapper_url("", {"lat": 1, "lon": 2}) == ""


def test_demo_indicators_and_sms():
    d = R.DemoRouter()
    st = d.status()
    for k in ("rssi", "lteUlBw", "wanIp", "cellId", "enbId"):
        assert st.get(k) is not None, k
    assert d.antenna()["supported"] and d.sms_list()["messages"] and d.ussd("*144#")["content"]
    assert d.raw("signal")["demo"]


def test_api_flow():
    c = NC.app.test_client()
    assert c.post("/api/login", json={"pin": "1234"}).status_code == 200
    for url in ("/api/router/antenna", "/api/router/sms", "/api/router/raw/signal", "/api/towers", "/api/vpn"):
        r = c.get(url)
        assert r.status_code == 200, (url, r.status_code)
    assert c.get("/api/towers").get_json()["serving"]["cellmapper"].startswith("https://www.cellmapper.net")
    assert c.post("/api/router/ussd", json={"code": "*144#"}).status_code == 200
    assert c.post("/api/router/ussd", json={"code": "abc"}).status_code == 400
    assert c.post("/api/router/antenna", json={"mode": "external"}).status_code == 200
    html = open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "web", "app.html"), encoding="utf-8").read()
    assert "tile.openstreetmap.org" not in html and "basemaps.cartocdn.com" in html
    assert NC.VERSION >= "8.0.0"




def test_tools_companion():
    c = NC.app.test_client()
    assert c.post("/api/login", json={"pin": "1234"}).status_code == 200
    r = c.get("/api/tools"); assert r.status_code == 200
    tools = {t["id"]: t for t in r.get_json()["tools"]}
    for tid in ("openvpn", "opencellid", "cellmapper", "bands", "cloudflared", "ngrok", "winget", "openvpn-mobile"):
        assert tid in tools and tools[tid]["icon"] and tools[tid]["service"], tid
    assert tools["bands"]["installed"] is True
    assert tools["openvpn"]["kind"] == "builtin"
    assert c.post("/api/tools/install", json={"id": "cloudflared"}).status_code == 200
    assert c.post("/api/tools/install", json={"id": "cellmapper"}).status_code == 400
    assert NC.VERSION == "9.0.2"


def test_tool_exe_off_path():
    # أداة مثبّتة عبر winget خارج PATH العملية يجب أن تُكتشف (WinGet\Links / WindowsApps)
    import pathlib
    lad = pathlib.Path(tempfile.mkdtemp(prefix="nc-lad-"))
    for rel in ("Microsoft/WinGet/Links/ngrok.exe", "Microsoft/WindowsApps/winget.exe"):
        p = lad / rel; p.parent.mkdir(parents=True, exist_ok=True); p.write_bytes(b"MZ")
    old = os.environ.get("LocalAppData")
    os.environ["LocalAppData"] = str(lad)
    try:
        assert NC._tool_exe("ngrok") == str(lad / "Microsoft/WinGet/Links/ngrok.exe")
        assert NC._tool_exe("winget") == str(lad / "Microsoft/WindowsApps/winget.exe")
        assert NC._tool_exe("cloudflared") is None
    finally:
        if old is None:
            os.environ.pop("LocalAppData", None)
        else:
            os.environ["LocalAppData"] = old



def test_portable_openvpn_bundled():
    import server_tools as SV
    d = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "tools", "openvpn")
    for f in ("openvpn.exe", "wintun.dll", "libcrypto-3-x64.dll", "libssl-3-x64.dll",
              "libpkcs11-helper-1.dll", "vcruntime140.dll", "LICENSE-OpenVPN.txt"):
        assert os.path.exists(os.path.join(d, f)), f
    src = open(os.path.join(os.path.dirname(d), "..", "server_tools.py"), encoding="utf-8").read()
    assert "tools" in src and "wintun" in src and "winget install -e --id OpenVPN" not in src

def test_v90_shield_authority_limit():
    assert os.path.exists(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                                       "tools", "openvpn", "tapctl.exe"))
    h = open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                          "web", "app.html"), encoding="utf-8").read()
    assert "V.shield" in h and "['vpn'" not in h and "2 ميجا" in h
    c = NC.app.test_client()
    assert c.post("/api/login", json={"pin": "1234"}).status_code == 200
    A = c.get("/api/authority").get_json()
    assert A["score"] >= 50 and len(A["checks"]) == 7
    D = c.get("/api/vpn/diagnostics").get_json()
    assert D["adapter"] == "NetCenter Wintun"
    r = c.post("/api/devices/limit", json={"mac": "1A:2B:3C:4D:5E:07", "ip": "192.168.8.107", "down": 2, "up": 1})
    assert r.status_code == 200 and r.get_json()["applied"] is True
    O = c.get("/api/tools/overview").get_json()
    assert O["public"]["ip"] and O["latency"]


if __name__ == "__main__":
    for name, fn in sorted(globals().items()):
        if name.startswith("test_"):
            fn(); print("✓", name)
    print("كل اختبارات 8.0 نجحت")
