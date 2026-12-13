# مواصفات VPN المجاني في مركز الشبكة (للبناء الكامل في أي برنامج)

## 1) الدول المطلوبة (المفضلة — تظهر أولاً دائماً)
| الرمز | الدولة | ملاحظة |
|---|---|---|
| SA | السعودية | نادراً ما يوجد خادم مجاني — يُفحص كل 15 دقيقة وينبّه عند توفره |
| EG | مصر | نادراً — نفس الفحص الدوري |
| IS | آيسلندا | نادراً — نفس الفحص الدوري |
| TH | تايلاند | متوفرة غالباً |

الإعداد في `data/config.json`: `"vpn_fav": ["SA","EG","IS","TH"]` ويمكن تعديله من `POST /api/vpn/fav {"list":["SA","EG","IS","TH"]}`.

> الخوادم المجانية يشغّلها متطوعون؛ لا يمكن ضمان وجود خادم في دولة معيّنة في كل وقت. الحل المضمون لدولة محددة = خدمة مدفوعة أو خادم خاص (VPS) في تلك الدولة.

## 2) مصدر الخوادم
- الرابط: `http://www.vpngate.net/api/iphone/` (مجاني، بلا تسجيل، مشروع جامعة تسوكوبا).
- الصيغة: CSV. السطر الأول `*vpn_servers`، الثاني رأس الأعمدة يبدأ بـ `#`، والأخير `*`.
- الأعمدة: `HostName, IP, Score, Ping, Speed, CountryLong, CountryShort, NumVpnSessions, Uptime, TotalUsers, TotalTraffic, LogType, Operator, Message, OpenVPN_ConfigData_Base64`
- قيم رقمية قد تكون `-` أو فارغة → عاملها كـ 0.
- `Speed` بالبت/ثانية (÷1,000,000 = Mbps). `Uptime` بالمللي ثانية.
- التحديث: كل 15 دقيقة (تخزين مؤقت).

## 3) اختيار أفضل خادم لكل دولة
```
score = Mbps / (1 + Ping/100) / (1 + Sessions/50)
```
رتّب تنازلياً، واعرض أفضل 6 لكل دولة، ورتّب الدول حسب سرعة أفضل خادم.

## 4) بيانات الاتصال
| النوع | القيمة |
|---|---|
| اسم المستخدم | `vpn` |
| كلمة المرور | `vpn` |
| مفتاح L2TP/IPsec (PSK) | `vpn` |
| OpenVPN | الملف من `OpenVPN_ConfigData_Base64` (فكّ Base64) |

### تعديل ملف OpenVPN إلزامي (OpenVPN 2.6 / OpenVPN 3 / OpenVPN Connect)
أضف بعد سطر `client` (واحذف أي `data-ciphers` قديم):
```
data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305:AES-128-CBC
data-ciphers-fallback AES-128-CBC
```
(الدالة `vpn_patch()` في `netcenter.py`.)

## 5) الاتصال حسب المنصة (ما تم اختباره فعلاً)
| المنصة | الطريقة | النتيجة في الاختبار |
|---|---|---|
| ويندوز | OpenVPN Community (`openvpn.exe --config file --log file`)، النجاح عند ظهور `Initialization Sequence Completed` | ✔ نجح (اليابان ~38 Mbps) |
| ويندوز | L2TP/IPsec المدمج (`Add-VpnConnection -TunnelType L2tp -L2tpPsk vpn` + `rasdial`) | ✘ فشل مع كل الخوادم (خطأ 789) — احتياطي فقط |
| أندرويد/آيفون | ملف .ovpn بعد التعديل + تطبيق OpenVPN Connect | ✔ نجح بمحرك OpenVPN 3 (كندا، اليابان، كوريا، هولندا، لاتفيا) |
| راوتر هواوي | عميل L2TP عبر `vpn/l2tp_settings` (تجريبي) | لم يُختبر — غالباً يفشل لأن الخوادم تتطلب IPsec |

### لتطبيق أندرويد بـ VPN مدمج (بدون تطبيق خارجي)
- `VpnService` + محرك OpenVPN مفتوح (ics-openvpn / OpenVPN3 core) — رخصة GPL.
- تمرير ملف .ovpn بعد `vpn_patch` + المستخدم/كلمة المرور `vpn`.

### لآيفون بـ VPN مدمج
- يتطلب Apple Developer (99$/سنة) + صلاحية Network Extension (Packet Tunnel) + Xcode على Mac + نشر عبر App Store/TestFlight.
- البديل المجاني: .ovpn + OpenVPN Connect (يعمل الآن).

## 6) واجهات البرنامج (API)
| الطلب | الوظيفة |
|---|---|
| `GET /api/vpn` | `{favorites:[...], countries:[{cc,name,en,count,best,servers[]}], state, pc, router, routerCan, windows, err}` — `favorites[].unavailable=true` إن لم يوجد خادم |
| `GET /api/vpn?refresh=1` | تحديث فوري للقائمة |
| `POST /api/vpn {action:"connect", target:"pc"/"router", ip, host, country}` | اتصال |
| `POST /api/vpn {action:"disconnect", target}` | فصل |
| `GET /api/vpn/ovpn?ip=..&cc=..` | تنزيل ملف OpenVPN جاهز للجوال |
| `POST /api/vpn/fav {list:[...]}` | تعديل الدول المفضلة |

## 7) تنبيهات للمستخدم (تُعرض في الواجهة)
- الخوادم يشغّلها متطوعون، السرعة متغيرة، وتحتفظ بسجلات — لا تُستخدم لكلمات المرور أو البنوك.
- تشغيل VPN على الراوتر يمرّر كل أجهزة الشبكة ويخفض السرعة — يتطلب تأكيداً.
- التأكد من أن الاستخدام مسموح في سياسة المدرسة/الجهة.
