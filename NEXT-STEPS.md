# مركز الشبكة — خطة المرحلة القادمة (محفوظة 2026-12-09)

الإصدار الحالي: **7.1.1**. المستودع الخاص: `abodaood/netcenter` (البناء التلقائي عبر GitHub Actions).

## ما هو جاهز ومختبر
- ويندوز: البرنامج + المثبّت (`packaging/`) + العميل الدائم على الأجهزة (`agent.py`) — مختبر على Windows Server 2025 (`.github/workflows/test-windows.yml`).
- VPN مجاني (VPN Gate): قائمة الدول + اتصال الكمبيوتر عبر OpenVPN (مختبر: اليابان ~38 Mbps) + ملفات .ovpn للجوال (مختبرة بـ OpenVPN 3).
- أندرويد: تطبيق واجهة (Capacitor في `mobile/`) يكتشف البرنامج في الشبكة.
- آيفون: يعمل كتطبيق شاشة رئيسية (PWA) من رابط البرنامج.

## المطلوب في المرحلة القادمة
1. **حذف «نت كافيه»** واستبداله بـ **جدول استخدام الأجهزة**: لكل جهاز (أو مجموعة) وقت بداية ووقت نهاية وأيام الأسبوع؛ خارج الوقت يُحظر الجهاز.
   - هواوي: الحظر الموجود `set_block` (قائمة MAC) + مؤقّت في الخادم يطبّق الجدول كل دقيقة.
   - ميكروتك: `/ip firewall filter` مع `time=` (جدولة داخل الراوتر نفسه، تعمل حتى لو البرنامج مغلق).
   - الملفات: `routers_extra.py` (إزالة hs_*)، `netcenter.py` (`/api/hotspot` ← `/api/schedule`)، `web/app.html` (`ISUB.cafe` ← `ISUB.schedule`).
2. **إصلاح اتصالات الأجهزة**: زر «إصلاح» لكل جهاز ولكل الشبكة.
   - أجهزة عليها العميل: أمر جديد `repair` في `agent.py` (flushdns، renew، winsock reset، إعادة ضبط الشبكة الخاصة والجدار الناري، إعادة تشغيل خدمة الطباعة).
   - كل الأجهزة: إعادة حجز IP في الراوتر، فصل/وصل الجهاز من الواي فاي (حظر 5 ثوانٍ ثم رفع).
3. **اكتشاف الأجهزة المتعطلة**: فحص دوري (ping + ARP + منافذ الخدمة + آخر تقرير من العميل) وتنبيه:
   جهاز اختفى، IP مكرر، لا إنترنت، طابعة لا تستجيب، قرص ممتلئ، إعادة تشغيل معلّقة. يُضاف إلى `alerts` الموجودة.
4. **VPN مدمج في كل النسخ**:
   - ويندوز: تضمين OpenVPN Community (GPL) داخل مثبّت Inno Setup وتثبيته بصمت (`/S`) — بدل التنزيل عند أول استخدام.
   - أندرويد: تطبيق أصلي بـ `VpnService` + محرك OpenVPN (مثل ics-openvpn، رخصة GPL ← كود التطبيق يُنشر مفتوحاً). القائمة من `/api/vpn` أو مباشرة من VPN Gate.
   - آيفون: يتطلب حساب Apple Developer (99$/سنة) + إذن Network Extension + Mac مع Xcode + نشر عبر App Store/TestFlight. بدون ذلك: ملفات .ovpn مع تطبيق OpenVPN Connect (يعمل الآن).

## تشغيل وبناء
- من المصدر: `pip install -r requirements.txt` ثم `python netcenter.py` (أو `Start-NetCenter-Admin.bat`).
- سطح المكتب: `python desktop.py`.
- مثبّت ويندوز: `pyinstaller packaging/netcenter.spec` ثم Inno Setup `packaging/netcenter.iss`.
- أندرويد: داخل `mobile/`: `npm install && npx cap add android && npx cap sync android` ثم `./gradlew assembleRelease`.
- وضع المحاكاة بلا راوتر: `NETCENTER_ROUTER=demo`.

## ملاحظات تقنية مهمة
- `server_tools.ps()` يعمل بوضع `$ErrorActionPreference='Stop'` ويحذف `PSModulePath` الموروث — لا تُزل ذلك.
- اختيار تعريف الطابعة يتجنب «Universal Print Class Driver» (لا يُشارك — خطأ 0x80070BCE).
- ملفات VPN Gate تمر بـ `vpn_patch()` لتتوافق مع OpenVPN الحديث.
