"""اختبارات إصلاحات 7.5 — تشغيل: python -m pytest tests/ أو python tests/test_75.py"""
import os, sys, tempfile, time
os.environ.setdefault("NETCENTER_ROUTER", "demo")
os.environ.setdefault("NETCENTER_DATA", tempfile.mkdtemp(prefix="nc-test-"))
os.environ.setdefault("NETCENTER_PIN", "1234")
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import router as R
import netcenter as NC


def test_mask_normalization():
    assert R.masks_equal("000000000800C5", "800c5")
    assert R.mask_from_bands([1, 3, 20]) == "80005"
    assert R.bands_from_mask("18000000005") == [1, 3, 40, 41]


def test_allowed_bands_both_formats():
    combined = [{"Name": "LTE BC1/LTE BC3/LTE BC40/LTE BC41", "Value": "18000000005"},
                {"Name": "All bands", "Value": "7ffffffffffffff"}]
    assert R.parse_allowed_bands(combined)[0] == [1, 3, 40, 41]
    individual = [{"Name": "BC1", "Value": "1"}, {"Name": "BC3", "Value": "4"},
                  {"Name": "BC20", "Value": "80000"}, {"Name": "All", "Value": "7FFFFFFFFFFFFFFF"}]
    assert R.parse_allowed_bands(individual)[0] == [1, 3, 20]


def test_vpn_patch():
    cfg = "client\ndev tun\nproto tcp\nremote 1.2.3.4 443\ncipher AES-128-CBC\nresolv-retry infinite\n<ca>\nX\n</ca>\n"
    out = NC.vpn_patch(cfg)
    assert "resolv-retry infinite" not in out
    assert "auth-user-pass" in out and "data-ciphers" in out


def test_speed_rate_samples():
    # 10MB في ثانيتين بعد إحماء ثانية = 40Mbps تقريباً
    samples = [(0, 0), (1.0, 1_000_000), (2.0, 6_000_000), (3.0, 11_000_000)]
    assert NC._rate_from_samples(samples, warmup=1.0) == 40.0


def test_towers_parse_and_distance():
    els = [{"type": "node", "id": 1, "lat": 24.72, "lon": 46.68,
            "tags": {"man_made": "mast", "tower:type": "communication", "operator": "zain"}},
           {"type": "node", "id": 2, "lat": 24.71, "lon": 46.67,
            "tags": {"man_made": "mast", "tower:type": "lighting"}}]
    out = NC.parse_overpass(els, 24.7136, 46.6753)
    assert len(out) == 1 and out[0]["compass"] == "الشمال الشرقي" and 700 < out[0]["dist_m"] < 1000


def test_api_demo_flow():
    c = NC.app.test_client()
    assert c.post("/api/login", json={"pin": "1234"}).status_code in (200, 400)
    # bands lock (CA merge)
    r = c.post("/api/bands", json={"bands": [1, 3, 20]})
    assert r.status_code == 200, r.get_json()
    r = c.post("/api/bands", json={"bands": ["x"]})
    assert r.status_code == 400
    # towers
    r = c.post("/api/towers", json={"lat": 24.7136, "lon": 46.6753, "radius": 5000})
    j = r.get_json(); assert r.status_code == 200 and j["towers"], j
    assert j["serving"]["enbId"] == 4822
    # vpn quick connect (demo) -> job completes
    r = c.post("/api/vpn", json={"action": "connect", "target": "pc", "cc": "", "ip": ""})
    assert r.status_code == 200, r.get_json()
    for _ in range(30):
        time.sleep(0.5)
        j = c.get("/api/vpn/status").get_json()
        if not j["job"]["running"]:
            break
    assert j["job"]["phase"] == "connected", j
    assert c.post("/api/vpn", json={"action": "disconnect", "target": "pc"}).status_code == 200
    # speedtest endpoint shape (لا نشغّل قياساً حقيقياً في الاختبار)
    j = c.get("/api/speedtest").get_json()
    assert {"mbps", "up", "ping", "phase"} <= set(j)


if __name__ == "__main__":
    for name, fn in sorted(dict(globals()).items()):
        if name.startswith("test_"):
            fn(); print("OK", name)
    print("ALL TESTS PASSED")
