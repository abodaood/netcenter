#!/usr/bin/env bash
# دمج محرك OpenVPN (ics-openvpn v0.7.51 — GPLv2) في تطبيق أندرويد.
# يُستدعى من build.yml بعد `npx cap add android`. عند أي فشل يخرج برمز غير صفري،
# ويكمل سير العمل بناء التطبيق بدون المحرك (الواجهة تسقط تلقائياً إلى ملف .ovpn).
set -e
cd "$(dirname "$0")/../../.."          # → mobile/
ICS=android/ics-openvpn
MOD=$ICS/main

echo '== استنساخ ics-openvpn v0.7.51 مع وحداته الفرعية =='
rm -rf "$ICS"
git clone --depth 1 --branch v0.7.51 --recurse-submodules --shallow-submodules \
  https://github.com/schwabe/ics-openvpn.git "$ICS"

echo '== تحويل موديول main من تطبيق إلى مكتبة =='
python3 - <<'PATCHEOF'
import re, pathlib
p = pathlib.Path('android/ics-openvpn/main/build.gradle.kts')
s = p.read_text(encoding='utf-8')

def drop(pattern, flags=re.S):
    global s
    s2 = re.sub(pattern, '', s, count=1, flags=flags)
    assert s2 != s, 'لم يُعثر على: ' + pattern[:60]
    s = s2

# مكتبة بدل تطبيق
s = s.replace('ApplicationVariant', 'LibraryVariant')
s = s.replace('android.applicationVariants.all', 'android.libraryVariants.all')
# AGP 8.2 يعطّل BuildConfig في المكتبات افتراضياً
s = s.replace('buildFeatures {\n        aidl = true\n    }', 'buildFeatures {\n        aidl = true\n        buildConfig = true\n    }')
assert 'buildConfig = true' in s
s = s.replace('alias(libs.plugins.android.application)', 'id("com.android.library")')
s = s.replace('alias(libs.plugins.kotlin.android)', 'id("org.jetbrains.kotlin.android")')
drop(r'\n    id\("checkstyle"\)')
drop(r'\n    buildToolsVersion = "[^"]*"')
drop(r'\n        versionCode = \d+')
drop(r'\n        versionName = "[^"]*"')
drop(r'\n            versionNameSuffix = "[^"]*"')
drop(r'\n    signingConfigs \{.*?\n    \}\n')
drop(r'\n    buildTypes \{.*?\n    \}\n')
drop(r'\n    splits \{.*?\n    \}\n')
drop(r'\n    bundle \{.*?\n    \}\n')
# نكهتا skeleton وovpn2 فقط: حذف نكهة الواجهة ui ونكهة openvpn3
drop(r'\n        create\("ui"\) \{\n        \}\n')
drop(r'\n        create\("ui"\) \{\n            dimension = "implementation"\n        \}\n')
drop(r'\n        create\("ovpn23"\)\n        \{\n.*?\n        \}\n')
drop(r'\ndependencies \{.*?\n\}\n')
s += """
dependencies {
    implementation("androidx.annotation:annotation:1.7.0")
    implementation("androidx.core:core-ktx:1.12.0")
    implementation("org.jetbrains.kotlin:kotlin-stdlib:1.9.0")
}
"""
drop(r'\nfun DependencyHandler\.uiImplementation\(dependencyNotation: Any\): Dependency\? =\n    add\("uiImplementation", dependencyNotation\)\n')
assert 'libs.' not in s, 'بقيت إشارات إلى مستودع الإصدارات'
p.write_text(s, encoding='utf-8')

# Manifest المكتبة: إزالة سمات التطبيق (الاسم/الأيقونة/الثيم) حتى لا تتعارض مع التطبيق المضيف
mf = pathlib.Path('android/ics-openvpn/main/src/main/AndroidManifest.xml')
t = mf.read_text(encoding='utf-8')
for attr in ('android:icon="@mipmap/ic_launcher"', 'android:roundIcon="@mipmap/ic_launcher_round"',
             'android:label="@string/app"', 'android:theme="@style/blinkt"'):
    assert attr in t, attr
    t = t.replace(attr, '')
mf.write_text(t, encoding='utf-8')
print('تم تحويل الموديول إلى مكتبة')
PATCHEOF

echo '== ربط المحرك بمشروع أندرويد =='
python3 - <<'WIREEOF'
import pathlib, re
# 1) settings.gradle: إدراج الموديول
sg = pathlib.Path('android/settings.gradle')
t = sg.read_text(encoding='utf-8')
if ':openvpn-core' not in t:
    t += "\ninclude ':openvpn-core'\nproject(':openvpn-core').projectDir = new File('ics-openvpn/main')\n"
    sg.write_text(t, encoding='utf-8')

# 2) build.gradle الجذري: تعريف إضافة Kotlin بنسختها حتى يجدها الموديول
bg = pathlib.Path('android/build.gradle')
t = bg.read_text(encoding='utf-8')
if 'org.jetbrains.kotlin.android' not in t:
    plug = "plugins {\n    id 'org.jetbrains.kotlin.android' version '1.9.0' apply false\n}\n\n"
    if 'plugins {' in t:
        t = t.replace('plugins {', "plugins {\n    id 'org.jetbrains.kotlin.android' version '1.9.0' apply false", 1)
    else:
        m = re.search(r'buildscript\s*\{.*?\n\}\n', t, re.S)
        assert m, 'لم يُعثر على كتلة buildscript في build.gradle الجذري'
        t = t[:m.end()] + plug + t[m.end():]
    bg.write_text(t, encoding='utf-8')

# 3) app/build.gradle: أبعاد النكهات + jniLibs + الاعتماد على المحرك
ap = pathlib.Path('android/app/build.gradle')
t = ap.read_text(encoding='utf-8')
if 'openvpn-core' not in t:
    t += """
android {
    defaultConfig {
        missingDimensionStrategy 'implementation', 'skeleton'
        missingDimensionStrategy 'ovpnimpl', 'ovpn2'
    }
    packaging {
        jniLibs {
            useLegacyPackaging true
        }
    }
}

dependencies {
    implementation project(':openvpn-core')
}
"""
    ap.write_text(t, encoding='utf-8')

# 4) variables.gradle: minSdkVersion 24
vg = pathlib.Path('android/variables.gradle')
t = vg.read_text(encoding='utf-8')
t = re.sub(r'minSdkVersion = \d+', 'minSdkVersion = 24', t)
vg.write_text(t, encoding='utf-8')
print('تم الربط')
WIREEOF

echo '== تم دمج محرك OpenVPN =='
