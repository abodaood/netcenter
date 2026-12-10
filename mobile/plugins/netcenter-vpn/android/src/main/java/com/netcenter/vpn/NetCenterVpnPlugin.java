package com.netcenter.vpn;

import android.content.Context;
import android.content.Intent;

import com.getcapacitor.JSObject;
import com.getcapacitor.Plugin;
import com.getcapacitor.PluginCall;
import com.getcapacitor.PluginMethod;
import com.getcapacitor.annotation.CapacitorPlugin;

import java.io.StringReader;
import java.net.NetworkInterface;
import java.util.Collections;

/**
 * اتصال VPN مباشر من التطبيق عبر محرك OpenVPN المدمج (ics-openvpn v0.7.51 — GPLv2).
 * يستخدم الانعكاس (reflection) حتى يُبنى التطبيق مع أو بدون المحرك:
 * إن لم يُدمج المحرك في البناء يرجع ok=false وتسقط الواجهة إلى ملف .ovpn.
 */
@CapacitorPlugin(name = "NetCenterVpn")
public class NetCenterVpnPlugin extends Plugin {

    private Class<?> ovpn(String name) throws ClassNotFoundException {
        return Class.forName("de.blinkt.openvpn." + name, false, getContext().getClassLoader());
    }

    private static JSObject fail(String msg) {
        JSObject r = new JSObject();
        r.put("ok", false);
        r.put("error", msg);
        return r;
    }

    @PluginMethod
    public void connect(PluginCall call) {
        String config = call.getString("config", "");
        String username = call.getString("username", "vpn");
        String password = call.getString("password", "vpn");
        if (config == null || config.isEmpty()) {
            call.reject("ملف الاتصال فارغ");
            return;
        }
        try {
            Context ctx = getContext();
            // ConfigParser: يحوّل ملف .ovpn (بعد vpn_patch في الخادم) إلى VpnProfile
            Class<?> parserCls = ovpn("core.ConfigParser");
            Object parser = parserCls.getDeclaredConstructor().newInstance();
            parserCls.getMethod("parseConfig", java.io.Reader.class).invoke(parser, new StringReader(config));
            Object profile = parserCls.getMethod("convertProfile").invoke(parser);
            Class<?> profileCls = ovpn("VpnProfile");
            profileCls.getField("mName").set(profile, "NetCenter");
            profileCls.getField("mUsername").set(profile, username);
            profileCls.getField("mPassword").set(profile, password);
            // حفظ كملف مؤقت ثم تشغيل LaunchVPN (يعرض موافقة أندرويد أول مرة ثم يتصل)
            Class<?> pmCls = ovpn("core.ProfileManager");
            pmCls.getMethod("setTemporaryProfile", Context.class, profileCls).invoke(null, ctx, profile);
            String uuid = (String) profileCls.getMethod("getUUIDString").invoke(profile);
            Intent i = new Intent(ctx, ovpn("LaunchVPN"));
            i.putExtra("de.blinkt.openvpn.shortcutProfileUUID", uuid); // LaunchVPN.EXTRA_KEY
            i.setAction(Intent.ACTION_MAIN);
            i.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
            ctx.startActivity(i);
            JSObject r = new JSObject();
            r.put("ok", true);
            call.resolve(r);
        } catch (ClassNotFoundException e) {
            call.resolve(fail("محرك VPN غير مدمج في هذا البناء — استخدم ملف .ovpn مع OpenVPN Connect"));
        } catch (Exception e) {
            Throwable c = e.getCause() != null ? e.getCause() : e;
            call.reject("تعذّر الاتصال: " + c.getMessage());
        }
    }

    @PluginMethod
    public void disconnect(PluginCall call) {
        try {
            ovpn("core.ProfileManager")
                    .getMethod("setConntectedVpnProfileDisconnected", Context.class)
                    .invoke(null, getContext());
            JSObject r = new JSObject();
            r.put("ok", true);
            call.resolve(r);
        } catch (ClassNotFoundException e) {
            call.resolve(fail("محرك VPN غير مدمج في هذا البناء"));
        } catch (Exception e) {
            call.reject("تعذّر الفصل: " + e.getMessage());
        }
    }

    @PluginMethod
    public void status(PluginCall call) {
        boolean tun = false;
        try {
            for (NetworkInterface ni : Collections.list(NetworkInterface.getNetworkInterfaces())) {
                if (ni.isUp() && (ni.getName().startsWith("tun") || ni.getName().startsWith("ppp"))) {
                    tun = true;
                    break;
                }
            }
        } catch (Exception ignored) {
        }
        JSObject r = new JSObject();
        r.put("connected", tun);
        call.resolve(r);
    }
}
