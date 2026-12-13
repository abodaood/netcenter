"""
مركز الشبكة — أدوات السيرفر (ويندوز)
مشاركات SMB، مستخدمو المشاركة، مشاركة الطابعات، فحص الاتصال، تجهيز الخدمات (SQL Server / IIS)،
ومجموعة العمل. كل أوامر ويندوز تمر عبر PowerShell مع تمرير القيم في متغيرات البيئة (لا دمج نصوص).
على غير ويندوز، أو في وضع العرض، يعمل DemoServer بمحاكاة.
"""
from __future__ import annotations

import json
import os
import platform
import random
import re
from pathlib import Path
import socket
import subprocess
import threading
import time
import uuid

IS_WIN = platform.system() == "Windows"
NAME_RX = re.compile(r"^[A-Za-z0-9_\-\u0600-\u06FF ]{1,40}$")
SAFE_DB = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,60}$")
CREATE_NO_WINDOW = 0x08000000


def ps(script: str, env: dict | None = None, timeout: int = 120, strict: bool = True) -> tuple[int, str]:
    """يشغّل PowerShell. المتغيرات تُمرَّر عبر $env:NC_* فقط.
    strict: أي خطأ يوقف السكربت فلا يُطبع 'OK' — حتى لا يُعتبر الفشل نجاحاً."""
    e = dict(os.environ)
    for _k in [k for k in e if k.upper() == "PSMODULEPATH"]:  # مسارات PowerShell 7 الموروثة تمنع Windows PowerShell من تحميل وحداته
        e.pop(_k)
    for k, v in (env or {}).items():
        e["NC_" + k] = "" if v is None else str(v)
    try:
        p = subprocess.run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command",
                            "[Console]::OutputEncoding=[Text.Encoding]::UTF8;" + ("$ErrorActionPreference='Stop';" if strict else "") + script],
                           capture_output=True, text=True, encoding="utf-8", errors="ignore", timeout=timeout, env=e,
                           creationflags=CREATE_NO_WINDOW)
        return p.returncode, (p.stdout or "") + (p.stderr or "")
    except subprocess.TimeoutExpired:
        return 1, "انتهت المهلة"
    except FileNotFoundError:
        return 1, "PowerShell غير موجود"


def ps_json(script: str, env=None, timeout=60):
    code, out = ps(script + " | ConvertTo-Json -Depth 4 -Compress", env, timeout, strict=False)
    out = out.strip()
    if not out:
        return []
    try:
        d = json.loads(out[out.find("[") if out.lstrip().startswith("[") else out.find("{"):])
    except Exception:
        return []
    return d if isinstance(d, list) else [d]


def is_admin() -> bool:
    """هل يعمل البرنامج بصلاحيات مدير؟ OpenVPN يحتاجها لإضافة المسارات ومحوّل TUN —
    بدونها يفشل الاتصال بصمت كما في Avira الذي يعمل كخدمة نظام."""
    if not IS_WIN:
        return False
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


# ------------------------------------------------------------ connectivity (any OS)
PORTS = {445: "مشاركة الملفات", 3389: "سطح المكتب البعيد", 9100: "طابعة RAW", 631: "طابعة IPP", 515: "طابعة LPD",
         80: "ويب", 1433: "SQL Server", 139: "NetBIOS"}


def tcp_open(ip: str, port: int, timeout=0.7) -> bool:
    try:
        socket.create_connection((ip, port), timeout=timeout).close()
        return True
    except Exception:
        return False


def ping(ip: str) -> float | None:
    cmd = ["ping", "-n", "1", "-w", "800", ip] if IS_WIN else ["ping", "-c", "1", "-W", "1", ip]
    try:
        t0 = time.time()
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=4, errors="ignore",
                           creationflags=CREATE_NO_WINDOW if IS_WIN else 0)
        if p.returncode != 0:
            return None
        m = re.search(r"(?:time|الوقت)[=<]\s*([\d.]+)", p.stdout)
        return float(m.group(1)) if m else round((time.time() - t0) * 1000, 1)
    except Exception:
        return None


def check_host(ip: str, ports=(445, 3389, 9100, 631, 80, 1433)) -> dict:
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(8) as ex:
        pr = dict(zip(ports, ex.map(lambda p: tcp_open(ip, p), ports)))
    ms = ping(ip)
    online = ms is not None or any(pr.values())
    return {"ip": ip, "online": online, "ms": ms, "ports": {str(k): v for k, v in pr.items()},
            "printer": pr.get(9100) or pr.get(631) or pr.get(515, False), "smb": pr.get(445, False), "t": time.time()}


# ------------------------------------------------------------ jobs (long installs)
JOBS: dict[str, dict] = {}


def start_job(title: str, fn, *a) -> str:
    jid = uuid.uuid4().hex[:8]
    J = {"id": jid, "title": title, "running": True, "ok": None, "log": [], "t": time.time()}
    JOBS[jid] = J

    def say(line):
        J["log"].append(line)
        del J["log"][:-400]

    def run():
        try:
            J["ok"] = bool(fn(say, *a))
        except Exception as e:
            say("خطأ: " + str(e))
            J["ok"] = False
        J["running"] = False
    threading.Thread(target=run, daemon=True).start()
    return jid


def ps_stream(say, script: str, env=None, timeout=3600) -> bool:
    e = dict(os.environ)
    for _k in [k for k in e if k.upper() == "PSMODULEPATH"]:  # مسارات PowerShell 7 الموروثة تمنع Windows PowerShell من تحميل وحداته
        e.pop(_k)
    for k, v in (env or {}).items():
        e["NC_" + k] = str(v)
    p = subprocess.Popen(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command",
                          "[Console]::OutputEncoding=[Text.Encoding]::UTF8;" + script],
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding="utf-8", errors="ignore",
                         env=e, creationflags=CREATE_NO_WINDOW)
    t0 = time.time()
    for line in p.stdout:
        line = line.rstrip()
        if line:
            say(line)
        if time.time() - t0 > timeout:
            p.kill()
            say("انتهت المهلة")
            return False
    return p.wait() == 0


# ------------------------------------------------------------ real Windows server
class WinServer:
    demo = False

    def info(self) -> dict:
        d = ps_json("""$cs=Get-CimInstance Win32_ComputerSystem; $os=Get-CimInstance Win32_OperatingSystem
$adm=([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
[pscustomobject]@{name=$env:COMPUTERNAME;os=$os.Caption;build=$os.BuildNumber;workgroup=$cs.Workgroup;domain=$cs.PartOfDomain;admin=$adm;
 ram=[math]::Round($cs.TotalPhysicalMemory/1GB,1)}""")
        r = d[0] if d else {"name": socket.gethostname(), "os": "Windows", "admin": False, "workgroup": ""}
        r["windows"] = True
        return r

    # ---- shares
    def shares(self) -> list[dict]:
        rows = ps_json("Get-SmbShare | Where-Object {-not $_.Special -and $_.Name -notmatch '\\$$'} | ForEach-Object { $a=(Get-SmbShareAccess -Name $_.Name | ForEach-Object { $_.AccountName + ':' + $_.AccessRight }) -join ', '; [pscustomobject]@{name=$_.Name;path=$_.Path;desc=$_.Description;access=$a;users=(Get-SmbSession -ErrorAction SilentlyContinue | Measure-Object).Count} }")
        return [{"name": r.get("name"), "path": r.get("path"), "desc": r.get("desc") or "", "access": r.get("access") or ""} for r in rows]

    def share_create(self, name, path, access, account) -> str:
        code, out = ps("""New-Item -ItemType Directory -Force -Path $env:NC_PATH | Out-Null
$acc = if($env:NC_ACCOUNT){$env:NC_ACCOUNT}else{'Everyone'}
if (Get-SmbShare -Name $env:NC_NAME -ErrorAction SilentlyContinue) { throw 'يوجد مشاركة بهذا الاسم' }
if ($env:NC_ACCESS -eq 'read') { New-SmbShare -Name $env:NC_NAME -Path $env:NC_PATH -ReadAccess $acc -Description 'NetCenter' | Out-Null; $r='ReadAndExecute' }
else { New-SmbShare -Name $env:NC_NAME -Path $env:NC_PATH -FullAccess $acc -Description 'NetCenter' | Out-Null; $r='Modify' }
$aclAcc = if($acc -eq 'Everyone'){'*S-1-1-0'}else{$acc}
icacls $env:NC_PATH /grant ($aclAcc + ':(OI)(CI)' + ($(if($r -eq 'Modify'){'M'}else{'RX'}))) /T /C /Q | Out-Null
if (-not (Get-SmbShare -Name $env:NC_NAME -ErrorAction SilentlyContinue)) { throw 'لم تُنشأ المشاركة' }
'OK'""", {"NAME": name, "PATH": path, "ACCESS": access, "ACCOUNT": account})
        if "OK" not in out:
            raise RuntimeError(clean_err(out))
        return f"\\\\{socket.gethostname()}\\{name}"

    def share_delete(self, name):
        code, out = ps("Remove-SmbShare -Name $env:NC_NAME -Force; 'OK'", {"NAME": name})
        if "OK" not in out:
            raise RuntimeError(clean_err(out))

    def share_user(self, user: str, password: str):
        """ينشئ (أو يحدّث) حساباً محلياً تستخدمه الأجهزة للوصول للمشاركات."""
        code, out = ps("""$p = ConvertTo-SecureString $env:NC_PW -AsPlainText -Force
if (Get-LocalUser -Name $env:NC_U -ErrorAction SilentlyContinue) { Set-LocalUser -Name $env:NC_U -Password $p -PasswordNeverExpires $true }
else { New-LocalUser -Name $env:NC_U -Password $p -PasswordNeverExpires -UserMayNotChangePassword -Description 'NetCenter share access' | Out-Null }
'OK'""", {"U": user, "PW": password})
        if "OK" not in out:
            raise RuntimeError(clean_err(out))

    # ---- printers
    def printers(self) -> list[dict]:
        rows = ps_json("Get-Printer | ForEach-Object { [pscustomobject]@{name=$_.Name;shared=$_.Shared;share=$_.ShareName;port=$_.PortName;driver=$_.DriverName;status=[string]$_.PrinterStatus;type=[string]$_.Type} }")
        ports = {r.get("Name"): r.get("PrinterHostAddress") for r in ps_json("Get-PrinterPort | Select-Object Name,PrinterHostAddress")}
        out = []
        for r in rows:
            out.append({"name": r.get("name"), "shared": bool(r.get("shared")), "share": r.get("share") or "", "port": r.get("port") or "",
                        "driver": r.get("driver") or "", "status": r.get("status") or "", "ip": ports.get(r.get("port")) or ""})
        return out

    def printer_share(self, name, share, on):
        code, out = ps("Enable-NetFirewallRule -Group '@FirewallAPI.dll,-28502' -ErrorAction SilentlyContinue | Out-Null;" + "if ($env:NC_ON -eq '1') { Set-Printer -Name $env:NC_NAME -Shared $true -ShareName $env:NC_SHARE } else { Set-Printer -Name $env:NC_NAME -Shared $false }; 'OK'",
                       {"NAME": name, "SHARE": share or re.sub(r"[^\w\-]", "", name)[:30] or "Printer", "ON": "1" if on else "0"})
        if "OK" not in out:
            raise RuntimeError(clean_err(out))

    def printer_add_ip(self, ip, name, hint=""):
        """يضيف طابعة شبكية بعنوانها إلى السيرفر بتعريف قابل للمشاركة (يستبعد تعريف Universal Print السحابي وPDF/XPS)."""
        code, out = ps(r"""$port = 'IP_' + $env:NC_IP
if (-not (Get-PrinterPort -Name $port -ErrorAction SilentlyContinue)) { Add-PrinterPort -Name $port -PrinterHostAddress $env:NC_IP }
$bad = 'Universal Print Class|Print To PDF|XPS|OneNote|Fax|Remote Desktop|Send To|Microsoft Shared Fax'
$inst = @(Get-PrinterDriver -ErrorAction SilentlyContinue | Where-Object { $_.Name -notmatch $bad })
$drv = $null
if ($env:NC_HINT) { $drv = ($inst | Where-Object { $_.Name -match [regex]::Escape($env:NC_HINT) } | Select-Object -First 1).Name }
if (-not $drv) { $drv = ($inst | Where-Object { $_.Name -match 'Universal Printing|Generic Plus|UniversalDriver|Universal Driver|PCL ?6|PCL ?5|PostScript|KX DRIVER|Kyocera' } | Select-Object -First 1).Name }
if (-not $drv) { foreach ($c in 'Microsoft PCL6 Class Driver','Microsoft PS Class Driver','Generic / Text Only') { try { Add-PrinterDriver -Name $c -ErrorAction Stop; $drv = $c; break } catch {} } }
if (-not $drv) { throw 'لا يوجد تعريف طابعة مناسب على هذا الكمبيوتر — ثبّت تعريف الطابعة من موقع الشركة المصنّعة ثم أعد المحاولة' }
$ex = Get-Printer -Name $env:NC_NAME -ErrorAction SilentlyContinue
if ($ex) { if ($ex.DriverName -match $bad -or $ex.PortName -ne $port) { Set-Printer -Name $env:NC_NAME -DriverName $drv -PortName $port } else { $drv = $ex.DriverName } }
else { Add-Printer -Name $env:NC_NAME -PortName $port -DriverName $drv }
'OK ' + $drv""", {"IP": ip, "NAME": name, "HINT": hint})
        if "OK" not in out:
            raise RuntimeError(clean_err(out))
        return out.strip().split("OK", 1)[-1].strip()

    # ---- services
    def roles(self) -> dict:
        d = ps_json("""$sql = Get-Service -Name 'MSSQL$SQLEXPRESS','MSSQLSERVER' -ErrorAction SilentlyContinue | Select-Object -First 1
$iis = Get-Service -Name W3SVC -ErrorAction SilentlyContinue
$smb = Get-Service -Name LanmanServer -ErrorAction SilentlyContinue
$spl = Get-Service -Name Spooler -ErrorAction SilentlyContinue
$wg = Get-Command winget -ErrorAction SilentlyContinue
[pscustomobject]@{sql=[string]$sql.Status;sqlName=[string]$sql.Name;iis=[string]$iis.Status;smb=[string]$smb.Status;spool=[string]$spl.Status;winget=[bool]$wg}""")
        r = d[0] if d else {}
        host = socket.gethostname()
        inst = "SQLEXPRESS" if "SQLEXPRESS" in (r.get("sqlName") or "") else ("" if r.get("sqlName") else "SQLEXPRESS")
        return {
            "file": {"state": "running" if r.get("smb") == "Running" else "stopped", "label": "خادم ملفات (SMB)"},
            "print": {"state": "running" if r.get("spool") == "Running" else "stopped", "label": "خادم طباعة"},
            "sql": {"state": "running" if r.get("sql") == "Running" else ("stopped" if r.get("sql") else "missing"), "label": "SQL Server Express",
                    "server": f"{host}\\{inst}" if inst else host, "port": 1433, "listening": tcp_open("127.0.0.1", 1433)},
            "iis": {"state": "running" if r.get("iis") == "Running" else ("stopped" if r.get("iis") else "missing"), "label": "خادم ويب (IIS)",
                    "url": f"http://{host}/"},
            "winget": bool(r.get("winget")),
        }

    def install_sql(self, say, sa_password: str) -> bool:
        say("تنزيل وتثبيت SQL Server 2022 Express عبر winget (قد يستغرق 10–20 دقيقة)…")
        ok = ps_stream(say, "winget install --id Microsoft.SQLServer.2022.Express -e --silent --accept-package-agreements --accept-source-agreements --disable-interactivity; exit $LASTEXITCODE")
        if not ok:
            say("لم يكتمل التثبيت عبر winget. تحقق من الإنترنت، أو ثبّت SQL Server Express يدوياً ثم اضغط «تهيئة».")
            return False
        return self.configure_sql(say, sa_password)

    def configure_sql(self, say, sa_password: str) -> bool:
        say("تهيئة SQL Server: تفعيل TCP 1433، المصادقة المختلطة، الجدار الناري…")
        ok = ps_stream(say, r"""$ErrorActionPreference='Stop'
$inst = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server\Instance Names\SQL').SQLEXPRESS
if (-not $inst) { $inst = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server\Instance Names\SQL').MSSQLSERVER; $svc='MSSQLSERVER'; $srv='.' } else { $svc='MSSQL$SQLEXPRESS'; $srv='.\SQLEXPRESS' }
if (-not $inst) { throw 'لم يُعثر على SQL Server مثبت' }
$base = "HKLM:\SOFTWARE\Microsoft\Microsoft SQL Server\$inst\MSSQLServer"
Set-ItemProperty "$base\SuperSocketNetLib\Tcp" -Name Enabled -Value 1
Set-ItemProperty "$base\SuperSocketNetLib\Tcp\IPAll" -Name TcpPort -Value '1433'
Set-ItemProperty "$base\SuperSocketNetLib\Tcp\IPAll" -Name TcpDynamicPorts -Value ''
Set-ItemProperty $base -Name LoginMode -Value 2
'تم تفعيل TCP والمصادقة المختلطة'
if (-not (Get-NetFirewallRule -DisplayName 'NetCenter SQL 1433' -ErrorAction SilentlyContinue)) {
  New-NetFirewallRule -DisplayName 'NetCenter SQL 1433' -Direction Inbound -Protocol TCP -LocalPort 1433 -Action Allow -Profile Private,Domain | Out-Null }
'تم فتح المنفذ 1433 للشبكات الخاصة'
Restart-Service -Name $svc -Force
Start-Sleep 3
if ($env:NC_SA) {
  $cn = New-Object System.Data.SqlClient.SqlConnection "Server=$srv;Integrated Security=True;TrustServerCertificate=True"
  $cn.Open(); $cmd=$cn.CreateCommand()
  $pw = $env:NC_SA.Replace("'","''")
  $cmd.CommandText = "ALTER LOGIN sa WITH PASSWORD=N'$pw'; ALTER LOGIN sa ENABLE;"; [void]$cmd.ExecuteNonQuery(); $cn.Close()
  'تم تعيين كلمة مرور sa وتفعيله' }
'جاهز ✓'""", {"SA": sa_password}, timeout=600)
        return ok

    def sql_dbs(self) -> list[str]:
        rows = ps_json(r"""$srv = if (Get-Service 'MSSQL$SQLEXPRESS' -ErrorAction SilentlyContinue) {'.\SQLEXPRESS'} else {'.'}
$cn = New-Object System.Data.SqlClient.SqlConnection "Server=$srv;Integrated Security=True;TrustServerCertificate=True"; $cn.Open()
$c=$cn.CreateCommand(); $c.CommandText="SELECT name FROM sys.databases WHERE database_id>4"; $r=$c.ExecuteReader(); $o=@()
while($r.Read()){ $o += [pscustomobject]@{name=$r.GetString(0)} }; $cn.Close(); $o""")
        return [r.get("name") for r in rows if r.get("name")]

    def sql_create_db(self, name):
        if not SAFE_DB.match(name or ""):
            raise RuntimeError("اسم القاعدة: حروف إنجليزية وأرقام و _ فقط، ويبدأ بحرف")
        code, out = ps(r"""$srv = if (Get-Service 'MSSQL$SQLEXPRESS' -ErrorAction SilentlyContinue) {'.\SQLEXPRESS'} else {'.'}
$cn = New-Object System.Data.SqlClient.SqlConnection "Server=$srv;Integrated Security=True;TrustServerCertificate=True"; $cn.Open()
$c=$cn.CreateCommand(); $c.CommandText = "CREATE DATABASE [" + $env:NC_DB + "]"; [void]$c.ExecuteNonQuery(); $cn.Close(); 'OK'""", {"DB": name})
        if "OK" not in out:
            raise RuntimeError(clean_err(out))

    def sql_login(self, db, user, password, role="rw"):
        """مستخدم SQL لقاعدة: قراءة فقط (ro) أو قراءة وكتابة (rw) أو مالك (owner)."""
        if not SAFE_DB.match(db or "") or not SAFE_DB.match(user or ""):
            raise RuntimeError("الأسماء: حروف إنجليزية وأرقام و _ فقط")
        if len(password or "") < 8:
            raise RuntimeError("كلمة المرور 8 أحرف على الأقل")
        roles = {"ro": "db_datareader", "rw": "db_datareader,db_datawriter", "owner": "db_owner"}.get(role, "db_datareader,db_datawriter")
        code, out = ps(r"""$srv = if (Get-Service 'MSSQL$SQLEXPRESS' -ErrorAction SilentlyContinue) {'.\SQLEXPRESS'} else {'.'}
$cn = New-Object System.Data.SqlClient.SqlConnection "Server=$srv;Integrated Security=True;TrustServerCertificate=True"; $cn.Open()
function Q($t){ $c=$cn.CreateCommand(); $c.CommandText=$t; [void]$c.ExecuteNonQuery() }
$u=$env:NC_USER; $d=$env:NC_DB; $pw=$env:NC_PW.Replace("'","''")
Q ("IF NOT EXISTS (SELECT 1 FROM sys.server_principals WHERE name=N'"+$u+"') CREATE LOGIN ["+$u+"] WITH PASSWORD=N'"+$pw+"', CHECK_POLICY=OFF ELSE ALTER LOGIN ["+$u+"] WITH PASSWORD=N'"+$pw+"'")
Q ("USE ["+$d+"]; IF NOT EXISTS (SELECT 1 FROM sys.database_principals WHERE name=N'"+$u+"') CREATE USER ["+$u+"] FOR LOGIN ["+$u+"]")
foreach($r in $env:NC_ROLES.Split(',')){ Q ("USE ["+$d+"]; ALTER ROLE ["+$r+"] ADD MEMBER ["+$u+"]") }
$cn.Close(); 'OK'""", {"DB": db, "USER": user, "PW": password, "ROLES": roles})
        if "OK" not in out:
            raise RuntimeError(clean_err(out))

    def sql_backup_now(self, db, folder):
        if not SAFE_DB.match(db or ""):
            raise RuntimeError("اسم القاعدة غير صالح")
        code, out = ps(r"""$srv = if (Get-Service 'MSSQL$SQLEXPRESS' -ErrorAction SilentlyContinue) {'.\SQLEXPRESS'} else {'.'}
$cn = New-Object System.Data.SqlClient.SqlConnection "Server=$srv;Integrated Security=True;TrustServerCertificate=True"; $cn.Open()
function Q($t){ $c=$cn.CreateCommand(); $c.CommandText=$t; [void]$c.ExecuteNonQuery() }
New-Item -ItemType Directory -Force -Path $env:NC_DIR | Out-Null
$f = Join-Path $env:NC_DIR ($env:NC_DB + '_' + (Get-Date -Format 'yyyyMMdd_HHmm') + '.bak')
$c=$cn.CreateCommand(); $c.CommandTimeout=3600; $c.CommandText="BACKUP DATABASE ["+$env:NC_DB+"] TO DISK=N'"+$f.Replace("'","''")+"' WITH INIT, COMPRESSION"
try { [void]$c.ExecuteNonQuery() } catch { $c.CommandText=$c.CommandText.Replace(', COMPRESSION',''); [void]$c.ExecuteNonQuery() }
Get-ChildItem $env:NC_DIR -Filter ($env:NC_DB + '_*.bak') | Sort-Object LastWriteTime -Descending | Select-Object -Skip 14 | Remove-Item -Force
$cn.Close(); 'OK ' + $f""", {"DB": db, "DIR": folder})
        if "OK" not in out:
            raise RuntimeError(clean_err(out))
        return out.split("OK", 1)[1].strip()

    def sql_backup_schedule(self, db, folder, hour, exe_cmd):
        """مهمة مجدولة يومية تنفّذ النسخ عبر مركز الشبكة (تحتفظ بآخر 14 نسخة)."""
        if not SAFE_DB.match(db or ""):
            raise RuntimeError("اسم القاعدة غير صالح")
        code, out = ps(r"""$name = 'NetCenter SQL Backup ' + $env:NC_DB
$a = New-ScheduledTaskAction -Execute 'cmd.exe' -Argument ('/c ' + $env:NC_CMD)
$t = New-ScheduledTaskTrigger -Daily -At ([datetime]::Today.AddHours([int]$env:NC_H))
Register-ScheduledTask -TaskName $name -Action $a -Trigger $t -User 'SYSTEM' -RunLevel Highest -Force | Out-Null; 'OK'""",
                       {"DB": db, "H": str(int(hour) % 24), "CMD": exe_cmd})
        if "OK" not in out:
            raise RuntimeError(clean_err(out))

    # ---- VPN on this computer (Windows built-in L2TP/IPsec, VPN Gate: PSK/user/pass = vpn)
    def vpn_connect(self, server, user="vpn", password="vpn", psk="vpn"):
        code, out = ps(r"""$n = 'NetCenter VPN'
$k = 'HKLM:\SYSTEM\CurrentControlSet\Services\PolicyAgent'
if ((Get-ItemProperty $k -ErrorAction SilentlyContinue).AssumeUDPEncapsulationContextOnSendRule -ne 2) {
  New-ItemProperty $k -Name AssumeUDPEncapsulationContextOnSendRule -PropertyType DWord -Value 2 -Force | Out-Null
  Restart-Service PolicyAgent -Force -ErrorAction SilentlyContinue }
rasdial.exe $n /disconnect 2>$null | Out-Null
Get-VpnConnection -Name $n -AllUserConnection -ErrorAction SilentlyContinue | Remove-VpnConnection -AllUserConnection -Force -ErrorAction SilentlyContinue
Add-VpnConnection -Name $n -ServerAddress $env:NC_SRV -TunnelType L2tp -L2tpPsk $env:NC_PSK -AuthenticationMethod MSChapv2 -EncryptionLevel Optional -AllUserConnection -RememberCredential -Force -WarningAction SilentlyContinue
$o = rasdial.exe $n $env:NC_U $env:NC_P 2>&1 | Out-String
if ($LASTEXITCODE -ne 0) { throw ('تعذّر الاتصال بالخادم: ' + ($o -split "`n" | Where-Object { $_ -match '\d{3}' } | Select-Object -First 1)) }
'OK'""", {"SRV": server, "U": user, "P": password, "PSK": psk}, timeout=90)
        if "OK" not in out:
            raise RuntimeError(clean_err(out))

    # ---- إصلاح الشبكة على هذا الخادم (بدون netsh int ip reset — لا نمس إعداد الخادم نفسه)
    def repair_local(self, say) -> bool:
        script = """
try { ipconfig /flushdns | Out-Null; 'تم تنظيف ذاكرة DNS' } catch { 'تعذّر تنظيف DNS: ' + $_.Exception.Message }
try { ipconfig /release  | Out-Null; ipconfig /renew | Out-Null; 'تم تجديد عنوان IP' } catch { 'تعذّر تجديد IP: ' + $_.Exception.Message }
try { netsh winsock reset | Out-Null; 'أُعيد ضبط Winsock (يكتمل بعد إعادة التشغيل)' } catch { 'تعذّر ضبط Winsock: ' + $_.Exception.Message }
try { Get-NetConnectionProfile | Set-NetConnectionProfile -NetworkCategory Private; 'أصبحت الشبكة «خاصة»' } catch { 'تعذّر ضبط نوع الشبكة: ' + $_.Exception.Message }
try { Enable-NetFirewallRule -DisplayGroup '@FirewallAPI.dll,-28502' -ErrorAction Stop; Enable-NetFirewallRule -DisplayGroup '@FirewallAPI.dll,-32752' -ErrorAction Stop; 'فُتحت مشاركة الملفات واكتشاف الشبكة في الجدار' } catch { 'تعذّر ضبط الجدار: ' + $_.Exception.Message }
foreach ($sv in 'fdrespub','FDResPub','SSDPSRV','upnphost','LanmanWorkstation','LanmanServer') { try { Set-Service $sv -StartupType Automatic -ErrorAction SilentlyContinue; Start-Service $sv -ErrorAction Stop } catch {} }
'شُغّلت خدمات الشبكة الأساسية'
try { Restart-Service Spooler -Force -ErrorAction Stop; 'أُعيد تشغيل خدمة الطباعة' } catch { 'تعذّرت إعادة خدمة الطباعة: ' + $_.Exception.Message }
'اكتمل إصلاح الخادم'
"""
        return ps_stream(say, script, timeout=600)

    # ---- OpenVPN (مجاني: OpenVPN Community) — يعمل حين يُحجب L2TP/IPsec
    OVPN_EXE = r"C:\Program Files\OpenVPN\bin\openvpn.exe"
    OVPN_EXES = [r"C:\Program Files\OpenVPN\bin\openvpn.exe", r"C:\Program Files (x86)\OpenVPN\bin\openvpn.exe"]

    def _ovpn_exe(self) -> str | None:
        """OpenVPN المحمول المدمج مع البرنامج أولاً (tools/openvpn — بلا تثبيت)،
        ثم نسخة مثبّتة رسمياً إن وجدت."""
        portable = Path(__file__).resolve().parent / "tools" / "openvpn" / "openvpn.exe"
        if portable.exists():
            return str(portable)
        for x in self.OVPN_EXES:
            if os.path.exists(x):
                return x
        return None

    def _ovpn_dir(self):
        d = Path(os.environ.get("NETCENTER_DATA") or (Path(os.environ.get("PROGRAMDATA") or Path.home()) / "NetCenter")) / "vpn"
        d.mkdir(parents=True, exist_ok=True)
        return d


    ADAPTER = "NetCenter Wintun"

    def _tapctl(self):
        exe = self._ovpn_exe()
        if not exe:
            return None
        t = Path(exe).parent / "tapctl.exe"
        return str(t) if t.exists() else None

    def _adapter_exists(self, tapctl):
        try:
            out = subprocess.run([tapctl, "list"], capture_output=True, text=True,
                                 timeout=30, creationflags=CREATE_NO_WINDOW)
            return self.ADAPTER.lower() in (out.stdout or "").lower()
        except Exception:
            return False

    def _create_adapter_via_wintun_dll(self):
        """إنشاء المحوّل عبر wintun.dll المدمجة مباشرة (WintunCreateAdapter).

        مهم: tapctl وحده لا يكفي على جهاز لم يُثبَّت عليه OpenVPN من قبل،
        لأنه يستدعي DiInstallDevice التي تبحث عن حزمة تعريف Wintun في
        مخزن تعريفات ويندوز (Driver Store) — وهي غير موجودة عندنا لأننا
        استخرجنا الملفات التنفيذية فقط دون تشغيل المثبّت. أما wintun.dll
        فتحمل التعريف الموقّع مدمجاً داخلها وتثبّته بنفسها عند إنشاء
        المحوّل (هكذا تعمل التطبيقات المحمولة مثل WireGuard). يحتاج مديراً
        وبايثون 64-بت لتحميل DLL بصيغة amd64."""
        exe = self._ovpn_exe()
        if not exe:
            return False, "OpenVPN المحمول غير موجود"
        dll = Path(exe).parent / "wintun.dll"
        if not dll.exists():
            return False, "wintun.dll غير موجودة بجانب OpenVPN المحمول"
        try:
            import ctypes
            lib = ctypes.WinDLL(str(dll), use_last_error=True)
            lib.WintunCreateAdapter.restype = ctypes.c_void_p
            lib.WintunCreateAdapter.argtypes = [ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_void_p]
            lib.WintunCloseAdapter.argtypes = [ctypes.c_void_p]
            # المحوّل يبقى موجوداً فقط ما دام مقبضه مفتوحاً: WintunCloseAdapter يحذف
            # المحوّل الذي أُنشئ بـ WintunCreateAdapter (سبب «There are no ... Wintun
            # adapters» في 9.0.1). لذلك نحتفظ بالمقبض مفتوحاً طوال عمل البرنامج.
            h = getattr(WinServer, "_wintun_handle", None)
            if h:
                return True, "المحوّل جاهز"
            lib.WintunOpenAdapter.restype = ctypes.c_void_p
            lib.WintunOpenAdapter.argtypes = [ctypes.c_wchar_p]
            handle = lib.WintunOpenAdapter(self.ADAPTER) or lib.WintunCreateAdapter(self.ADAPTER, "Wintun", None)
            if not handle:
                err = ctypes.get_last_error()
                return False, f"WintunCreateAdapter فشل (Win32 error {err})"
            WinServer._wintun_lib, WinServer._wintun_handle = lib, handle
            return True, "أُنشئ المحوّل وثُبّت تعريف Wintun من wintun.dll المدمجة"
        except OSError as e:
            # غالباً بايثون 32-بت لا يستطيع تحميل DLL بصيغة amd64
            return False, f"تعذّر تحميل wintun.dll: {e}"[:200]
        except Exception as e:
            return False, str(e)[:200]

    def ensure_wintun_adapter(self):
        """OpenVPN 2.6 لا ينشئ محوّل Wintun بنفسه — يجب إنشاؤه قبل الاتصال
        (هذا سبب فشل «تعذّر إنشاء محوّل Wintun» رغم صلاحيات المدير).
        ننشئه مرة واحدة باسم ثابت فيبقى جاهزاً لكل اتصال لاحق.
        الترتيب: موجود؟ ← إنشاء عبر wintun.dll (يثبّت التعريف المدمج،
        يعمل حتى لو لم يُثبَّت OpenVPN على الجهاز أبداً) ← tapctl كاحتياط
        (ينجح فقط إن كانت حزمة التعريف في مخزن تعريفات ويندوز أصلاً)."""
        tapctl = self._tapctl()
        if getattr(WinServer, "_wintun_handle", None):
            return True, "المحوّل جاهز"
        ok, why = self._create_adapter_via_wintun_dll()
        if ok:
            return True, why
        if not tapctl:
            return False, why + " — وtapctl.exe غير موجود بجانب OpenVPN المحمول"
        try:
            r = subprocess.run([tapctl, "create", "--hwid", "wintun", "--name", self.ADAPTER],
                               capture_output=True, text=True, timeout=60,
                               cwd=str(Path(tapctl).parent), creationflags=CREATE_NO_WINDOW)
            msg = ((r.stdout or "") + (r.stderr or "")).strip()
            if r.returncode == 0 or "already exists" in msg.lower() or self._adapter_exists(tapctl):
                return True, msg[-200:] or "أُنشئ المحوّل بـ tapctl"
            return False, (why + " | tapctl: " + (msg[-200:] or ("exit " + str(r.returncode))))[-300:]
        except Exception as e:
            return False, (why + " | tapctl: " + str(e))[:300]

    def vpn_diagnostics(self):
        exe = self._ovpn_exe()
        d = self._ovpn_dir()
        logf = d / "openvpn.log"
        tail = ""
        try:
            if logf.exists():
                tail = "\n".join(logf.read_text(errors="ignore").splitlines()[-25:])
        except OSError:
            pass
        adapters = ""
        tapctl = self._tapctl()
        if tapctl and IS_WIN:
            try:
                r = subprocess.run([tapctl, "list"], capture_output=True, text=True,
                                   timeout=30, creationflags=CREATE_NO_WINDOW)
                adapters = (r.stdout or r.stderr or "").strip()[-600:]
            except Exception as e:
                adapters = str(e)[:200]
        return {"admin": is_admin(), "exe": exe or "", "tapctl": tapctl or "",
                "adapter": self.ADAPTER, "adapters": adapters, "log_tail": tail,
                "windows": IS_WIN}

    def vpn_connect_ovpn(self, server, config: str, timeout=35):
        exe = self._ovpn_exe()
        if not exe:
            raise RuntimeError("ملفات OpenVPN المحمولة ناقصة من مجلد البرنامج (tools/openvpn) — أعد تنزيل الحزمة وفك ضغطها كاملة")
        if not is_admin():
            raise RuntimeError("VPN على هذا الكمبيوتر يحتاج تشغيل البرنامج كمدير (لإضافة المسارات) — أغلقه وشغّل Start-NetCenter-Admin.bat")
        self.vpn_disconnect()
        ok, why = self.ensure_wintun_adapter()
        if not ok:
            raise RuntimeError("تعذّر إنشاء محوّل Wintun رغم صلاحيات المدير: " + why +
                               " — جرّب إعادة تشغيل الكمبيوتر، وإن استمر أرسل لقطة من «تشخيص VPN» في قسم الحماية")
        d = self._ovpn_dir()
        cfg = d / "current.ovpn"
        logf = d / "openvpn.log"
        # تنظيف توجيهات VPN Gate التي تعلّق الاتصال: resolv-retry infinite يجعل
        # OpenVPN يعيد المحاولة للأبد فلا يفشل ولا ينجح، وغياب بيانات الدخول
        # يجعله ينتظر إدخالاً تفاعلياً في نافذة مخفية (السبب الرئيسي لتعطّل VPN)
        body = re.sub(r"(?m)^\s*(cipher|data-ciphers|data-ciphers-fallback|resolv-retry|auth-user-pass|verb|connect-retry.*|block-outside-dns)\b.*$\n?", "", config)
        extra = ("\ndata-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305:AES-128-CBC"
                 "\ndata-ciphers-fallback AES-128-CBC\nresolv-retry 3\nconnect-retry 2 5"
                 "\nconnect-retry-max 1\nconnect-timeout 15\nauth-nocache\nblock-outside-dns\nverb 3\n")
        cfg.write_text(body.rstrip() + extra, encoding="utf-8")
        auth = d / "auth.txt"
        auth.write_text("vpn\nvpn\n", encoding="utf-8")
        try:
            auth.chmod(0o600)
        except Exception:
            pass
        if logf.exists():
            logf.unlink()
        # Wintun: محوّل مدمج في wintun.dll بجانب openvpn.exe — يُثبّت تعريفه
        # تلقائياً عند أول اتصال (يحتاج مديراً)، فلا حاجة لمثبّت OpenVPN أصلاً
        args = [exe, "--config", str(cfg), "--auth-user-pass", str(auth)]
        self._ovpn = subprocess.Popen(args + [
                                       "--windows-driver", "wintun", "--dev-node", self.ADAPTER,
                                       "--log", str(logf)], cwd=str(Path(exe).parent),
                                      stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, creationflags=CREATE_NO_WINDOW)
        (d / "server.txt").write_text(server)
        t0 = time.time()
        while time.time() - t0 < timeout:
            time.sleep(1)
            txt = logf.read_text(errors="ignore") if logf.exists() else ""
            if "Initialization Sequence Completed" in txt:
                # انتظر حتى يعمل DNS عبر النفق (يتأخر ثوانٍ بعد الاتصال على بعض الخوادم)
                import socket as _so
                for _ in range(10):
                    try:
                        _so.getaddrinfo("www.google.com", 443)
                        break
                    except OSError:
                        time.sleep(1)
                return True
            if self._ovpn.poll() is not None or "AUTH_FAILED" in txt or "Exiting due to fatal error" in txt:
                break
        txt = logf.read_text(errors="ignore") if logf.exists() else ""
        self.vpn_disconnect()
        raise RuntimeError(self._ovpn_friendly(txt))

    @staticmethod
    def _ovpn_friendly(txt: str) -> str:
        low = txt.lower()
        if "auth_failed" in low:
            return "الخادم رفض الدخول (AUTH_FAILED) — خادم متطوع مزدحم أو متوقف"
        if "cannot allocate tun/tap" in low or "all tap-windows" in low or "no tap" in low or "wintun" in low:
            lines = [l for l in txt.splitlines() if l.strip()]
            return "مشكلة محوّل Wintun: " + (lines[-1][-160:] if lines else "غير معروف")
        if "route addition failed" in low or "access is denied" in low:
            return "تعذّرت إضافة مسارات VPN — شغّل البرنامج كمدير (Start-NetCenter-Admin.bat)"
        if "tls handshake failed" in low or "tls error" in low:
            return "فشلت مصافحة TLS مع الخادم — غالباً محجوب أو متوقف"
        if "connection refused" in low or "connection reset" in low:
            return "الخادم رفض الاتصال — متوقف حالياً"
        lines = [l for l in txt.splitlines() if l.strip()]
        return "الخادم لم يستجب: " + (lines[-1][-120:] if lines else "لا استجابة")

    def vpn_disconnect(self):
        self.vpn_killswitch(False)
        ps("rasdial.exe 'NetCenter VPN' /disconnect | Out-Null; 'OK'", strict=False, timeout=30)
        p = getattr(self, "_ovpn", None)
        if p and p.poll() is None:
            p.terminate()
            try:
                p.wait(8)
            except Exception:
                p.kill()
        else:
            # عملية OpenVPN الخاصة بنا فقط (بمسار ملفنا) — لا نقتل VPN آخر للمستخدم
            ps(r"""Get-CimInstance Win32_Process -Filter "Name='openvpn.exe'" -ErrorAction SilentlyContinue |
  Where-Object { $_.CommandLine -like '*NetCenter*vpn*current.ovpn*' } |
  ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }; 'OK'""",
               strict=False, timeout=30)
        self._ovpn = None

    def vpn_killswitch(self, on: bool) -> bool:
        """مفتاح إيقاف الطوارئ بأسلوب Avira (اختياري، مطفأ افتراضياً):
        عند سقوط النفق يُحجب كل خروج للإنترنت عدا OpenVPN نفسه والشبكة المحلية.
        يُزال تلقائياً عند الفصل. يحتاج صلاحيات مدير."""
        if not IS_WIN:
            return False
        if not on:
            ps(r"""Get-NetFirewallRule -DisplayName 'NetCenter-KillSwitch-*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue
Set-NetFirewallProfile -All -DefaultOutboundAction Allow -ErrorAction SilentlyContinue; 'OK'""", strict=False, timeout=60)
            return True
        if not is_admin():
            raise RuntimeError("مفتاح إيقاف الطوارئ يحتاج تشغيل البرنامج كمدير")
        exe = self._ovpn_exe() or r"C:\Program Files\OpenVPN\bin\openvpn.exe"
        code, out = ps(r"""$exe = $env:NC_EXE
Get-NetFirewallRule -DisplayName 'NetCenter-KillSwitch-*' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue
New-NetFirewallRule -DisplayName 'NetCenter-KillSwitch-OpenVPN' -Direction Outbound -Action Allow -Program $exe -Profile Any | Out-Null
New-NetFirewallRule -DisplayName 'NetCenter-KillSwitch-LAN' -Direction Outbound -Action Allow -RemoteAddress LocalSubnet -Profile Any | Out-Null
New-NetFirewallRule -DisplayName 'NetCenter-KillSwitch-DHCP' -Direction Outbound -Action Allow -Protocol UDP -LocalPort 68 -RemotePort 67 -Profile Any | Out-Null
Set-NetFirewallProfile -All -DefaultOutboundAction Block
'OK'""", {"EXE": exe}, timeout=60)
        if "OK" not in out:
            self.vpn_killswitch(False)
            raise RuntimeError("تعذّر تفعيل مفتاح إيقاف الطوارئ: " + clean_err(out))
        return True

    def vpn_status(self) -> dict:
        base = {"admin": is_admin(), "exe": bool(self._ovpn_exe()), "mode": "openvpn"}
        p = getattr(self, "_ovpn", None)
        if p and p.poll() is None:
            d = self._ovpn_dir()
            txt = (d / "openvpn.log").read_text(errors="ignore") if (d / "openvpn.log").exists() else ""
            return {**base, "server": (d / "server.txt").read_text() if (d / "server.txt").exists() else "",
                    "connected": "Initialization Sequence Completed" in txt,
                    "connecting": "Initialization Sequence Completed" not in txt}
        return {**base, **self._vpn_status_l2tp(), "connecting": False}

    def install_iis(self, say, folder: str) -> bool:
        say("تفعيل خادم الويب IIS من مزايا ويندوز…")
        ok = ps_stream(say, r"""$ErrorActionPreference='Stop'
Enable-WindowsOptionalFeature -Online -NoRestart -All -FeatureName IIS-WebServerRole,IIS-WebServer,IIS-DefaultDocument,IIS-StaticContent,IIS-HttpErrors,IIS-ManagementConsole | Out-Null
'تم تفعيل IIS'
if ($env:NC_DIR) { New-Item -ItemType Directory -Force -Path $env:NC_DIR | Out-Null
  Import-Module WebAdministration; Set-ItemProperty 'IIS:\Sites\Default Web Site' -Name physicalPath -Value $env:NC_DIR
  if (-not (Test-Path (Join-Path $env:NC_DIR 'index.html'))) { '<!doctype html><meta charset=utf-8><h1>خادم الويب يعمل ✓</h1>' | Out-File (Join-Path $env:NC_DIR 'index.html') -Encoding utf8 }
  'مجلد الموقع: ' + $env:NC_DIR }
if (-not (Get-NetFirewallRule -DisplayName 'NetCenter Web 80' -ErrorAction SilentlyContinue)) {
  New-NetFirewallRule -DisplayName 'NetCenter Web 80' -Direction Inbound -Protocol TCP -LocalPort 80 -Action Allow -Profile Private,Domain | Out-Null }
'جاهز ✓'""", {"DIR": folder}, timeout=1800)
        return ok

    def set_workgroup(self, name):
        code, out = ps("""$cs=Get-CimInstance Win32_ComputerSystem
if ($cs.PartOfDomain) { throw 'الجهاز منضم لنطاق (Domain) — لا يمكن تغيير مجموعة العمل' }
if ($cs.Workgroup -ne $env:NC_WG) { Add-Computer -WorkgroupName $env:NC_WG -Force -WarningAction SilentlyContinue; 'RESTART' } else { 'OK' }""", {"WG": name})
        if "RESTART" in out:
            return "restart"
        if "OK" in out:
            return "ok"
        raise RuntimeError(clean_err(out))


def clean_err(out: str) -> str:
    out = (out or "").strip()
    m = re.search(r"(?:^|\n)([^\n]*?)(?:\r?\n\s*At line|\r?\n\+ |$)", out)
    msg = (m.group(1) if m else out).strip() or out[:200]
    if re.search(r"Access is denied|الوصول مرفوض|Administrator|requires elevation|5\)", out, re.I):
        return "يحتاج صلاحية المسؤول — شغّل البرنامج بـ Start-NetCenter-Admin.bat"
    return msg[:240]


# ------------------------------------------------------------ demo server (simulation)
class DemoServer:
    demo = True

    def repair_local(self, say) -> bool:
        for line in ("تم تنظيف ذاكرة DNS", "تم تجديد عنوان IP", "أُعيد ضبط Winsock", "أصبحت الشبكة «خاصة»",
                     "فُتحت مشاركة الملفات واكتشاف الشبكة في الجدار", "شُغّلت خدمات الشبكة الأساسية",
                     "أُعيد تشغيل خدمة الطباعة", "اكتمل إصلاح الخادم"):
            say(line)
            time.sleep(0.15)
        return True

    def __init__(self):
        self._shares = [{"name": "Shared", "path": "D:\\YaSSeR-Programs\\NetCenter\\Shared", "desc": "NetCenter", "access": "netshare:Full"},
                        {"name": "المعلمين", "path": "D:\\School\\Teachers", "desc": "NetCenter", "access": "netshare:Change"}]
        self._printers = [{"name": "HP LaserJet Pro M404", "shared": True, "share": "HP404", "port": "IP_192.168.8.50", "driver": "HP Universal Printing PCL 6",
                           "status": "Normal", "ip": "192.168.8.50"},
                          {"name": "Canon iR2425", "shared": False, "share": "", "port": "USB001", "driver": "Canon Generic Plus UFR II", "status": "Normal", "ip": ""}]
        self._roles = {"sql": "missing", "iis": "missing"}
        self._dbs = []
        self._wg = "WORKGROUP"

    def info(self):
        return {"name": "DESKTOP-F3FC23C", "os": "Windows 11 Pro", "build": "26100", "workgroup": self._wg, "domain": False, "admin": True,
                "ram": 16.0, "windows": True}

    def shares(self): return [dict(s) for s in self._shares]

    def share_create(self, name, path, access, account):
        if any(s["name"] == name for s in self._shares):
            raise RuntimeError("يوجد مشاركة بهذا الاسم")
        self._shares.append({"name": name, "path": path, "desc": "NetCenter", "access": f"{account or 'Everyone'}:{'Read' if access == 'read' else 'Full'}"})
        return f"\\\\DESKTOP-F3FC23C\\{name}"

    def share_delete(self, name): self._shares = [s for s in self._shares if s["name"] != name]
    def share_user(self, user, pw): pass
    def printers(self): return [dict(p) for p in self._printers]

    def printer_share(self, name, share, on):
        for p in self._printers:
            if p["name"] == name:
                p["shared"], p["share"] = bool(on), (share or re.sub(r"[^\w\-]", "", name)[:30]) if on else ""

    def printer_add_ip(self, ip, name, hint=""):
        self._printers.append({"name": name, "shared": False, "share": "", "port": "IP_" + ip, "driver": "HP Universal Printing PCL 6", "status": "Normal", "ip": ip})
        return "HP Universal Printing PCL 6"

    def vpn_connect(self, server, user="vpn", password="vpn", psk="vpn"):
        time.sleep(1.5)
        self._vpn = server

    def vpn_connect_ovpn(self, server, config, timeout=40):
        time.sleep(1.5)
        self._vpn = server

    def vpn_disconnect(self):
        self._vpn = ""

    def vpn_killswitch(self, on):
        self._ks = bool(on)
        return True

    def vpn_diagnostics(self):
        return {"admin": True, "exe": "tools/openvpn/openvpn.exe", "tapctl": "tools/openvpn/tapctl.exe",
                "adapter": "NetCenter Wintun", "adapters": "NetCenter Wintun (wintun) — تجريبي",
                "log_tail": "Initialization Sequence Completed (تجريبي)", "windows": True}

    def ensure_wintun_adapter(self):
        return True, "تجريبي"

    def vpn_status(self):
        v = getattr(self, "_vpn", "")
        return {"server": v, "connected": bool(v), "connecting": False, "admin": True, "exe": True, "mode": "openvpn"}

    def roles(self):
        return {"file": {"state": "running", "label": "خادم ملفات (SMB)"}, "print": {"state": "running", "label": "خادم طباعة"},
                "sql": {"state": self._roles["sql"], "label": "SQL Server Express", "server": "DESKTOP-F3FC23C\\SQLEXPRESS", "port": 1433,
                        "listening": self._roles["sql"] == "running"},
                "iis": {"state": self._roles["iis"], "label": "خادم ويب (IIS)", "url": "http://DESKTOP-F3FC23C/"}, "winget": True}

    def install_sql(self, say, sa):
        for m in ["تنزيل SQL Server 2022 Express…", "تثبيت المحرك…", "تم التثبيت"]:
            say(m); time.sleep(0.8)
        return self.configure_sql(say, sa)

    def configure_sql(self, say, sa):
        for m in ["تم تفعيل TCP والمصادقة المختلطة", "تم فتح المنفذ 1433 للشبكات الخاصة", "تم تعيين كلمة مرور sa وتفعيله", "جاهز ✓"]:
            say(m); time.sleep(0.5)
        self._roles["sql"] = "running"
        return True

    def sql_dbs(self): return list(self._dbs)

    def sql_create_db(self, name):
        if not SAFE_DB.match(name or ""):
            raise RuntimeError("اسم القاعدة: حروف إنجليزية وأرقام و _ فقط، ويبدأ بحرف")
        self._dbs.append(name)

    def sql_login(self, db, user, password, role="rw"):
        if not SAFE_DB.match(db or "") or not SAFE_DB.match(user or ""):
            raise RuntimeError("الأسماء: حروف إنجليزية وأرقام و _ فقط")
        if len(password or "") < 8:
            raise RuntimeError("كلمة المرور 8 أحرف على الأقل")

    def sql_backup_now(self, db, folder):
        return (folder or "D:\\Backups") + "\\" + db + time.strftime("_%Y%m%d_%H%M.bak")

    def sql_backup_schedule(self, db, folder, hour, exe_cmd):
        return True

    def install_iis(self, say, folder):
        for m in ["تفعيل IIS…", "تم تفعيل IIS", "مجلد الموقع: " + (folder or "C:\\inetpub\\wwwroot"), "جاهز ✓"]:
            say(m); time.sleep(0.6)
        self._roles["iis"] = "running"
        return True

    def set_workgroup(self, name):
        self._wg = name
        return "restart"


def make_server(demo: bool):
    return WinServer() if IS_WIN and not demo else DemoServer()


# ------------------------------------------------------------ vendors (MAC → maker)
_MANUF = None


def vendor(mac: str) -> str:
    global _MANUF
    if not mac or len(mac) < 8 or mac == "SELF":
        return ""
    try:
        if _MANUF is None:
            import manuf
            _MANUF = manuf.MacParser(update=False)
        v = _MANUF.get_manuf_long(mac) or _MANUF.get_manuf(mac) or ""
        return re.sub(r"\b(Co\.?|Ltd\.?|Inc\.?|Corp(oration)?\.?|Technologies|Technology|Electronics|Limited|LLC|GmbH|,)\b", "", v).strip(" ,.") [:28]
    except Exception:
        return ""


def kind_from_vendor(v: str) -> str:
    v = (v or "").lower()
    if re.search(r"hewlett|\bhp\b|canon|epson|brother|kyocera|ricoh|xerox|lexmark|konica|sharp", v): return "printer"
    if re.search(r"apple", v): return "iphone"
    if re.search(r"samsung|xiaomi|oppo|vivo|huawei|honor|realme|oneplus|motorola|transsion|tecno|infinix|nokia", v): return "phone"
    if re.search(r"dell|lenovo|intel|realtek|asustek|micro-star|gigabyte|acer|liteon|azurewave|hon hai", v): return "pc"
    if re.search(r"hikvision|dahua|ezviz|uniview|axis", v): return "camera"
    if re.search(r"tp-link|ubiquiti|mikrotik|cisco|netgear|d-link|zte|tenda|ruijie|aruba", v): return "router"
    if re.search(r"lg electronics|tcl|hisense|roku|amazon|google", v): return "tv"
    return ""


# ------------------------------------------------------------ Wake-on-LAN
def wake_on_lan(mac: str, broadcast: str = "255.255.255.255") -> None:
    m = re.sub(r"[^0-9A-Fa-f]", "", mac or "")
    if len(m) != 12:
        raise RuntimeError("عنوان MAC غير صحيح")
    pkt = bytes.fromhex("FF" * 6 + m * 16)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    try:
        for port in (9, 7):
            s.sendto(pkt, (broadcast, port))
    finally:
        s.close()


# ------------------------------------------------------------ web / internet tools
SERVICES = [("google.com", "Google"), ("youtube.com", "YouTube"), ("madrasati.sa", "منصة مدرستي"), ("teams.microsoft.com", "Microsoft Teams"),
            ("zoom.us", "Zoom"), ("web.whatsapp.com", "WhatsApp"), ("outlook.office365.com", "Outlook / Office 365"), ("absher.sa", "أبشر"),
            ("cloudflare.com", "Cloudflare"), ("tiktok.com", "TikTok")]


def tcp_latency(host: str, port: int = 443, timeout=3.0) -> float | None:
    try:
        t0 = time.perf_counter()
        socket.create_connection((host, port), timeout=timeout).close()
        return round((time.perf_counter() - t0) * 1000, 1)
    except Exception:
        return None


def latency_all(hosts=None) -> list[dict]:
    from concurrent.futures import ThreadPoolExecutor
    hosts = hosts or SERVICES
    with ThreadPoolExecutor(10) as ex:
        res = list(ex.map(lambda h: tcp_latency(h[0]), hosts))
    return [{"host": h, "name": n, "ms": ms} for (h, n), ms in zip(hosts, res)]


def public_info() -> dict:
    import urllib.request
    for url in ("https://ipinfo.io/json", "https://ipwho.is/"):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "NetCenter"}), timeout=6) as r:
                d = json.loads(r.read().decode())
            return {"ip": d.get("ip"), "isp": d.get("org") or (d.get("connection") or {}).get("isp") or "",
                    "city": d.get("city") or "", "country": d.get("country") or d.get("country_code") or ""}
        except Exception:
            continue
    return {"ip": None}


def dns_lookup(name: str) -> dict:
    name = (name or "").strip().lower()
    name = re.sub(r"^https?://", "", name).split("/")[0]
    if not re.match(r"^[a-z0-9.\-]{1,253}$", name):
        raise RuntimeError("اسم غير صحيح")
    t0 = time.perf_counter()
    try:
        infos = socket.getaddrinfo(name, None)
    except socket.gaierror:
        return {"name": name, "ok": False, "ms": round((time.perf_counter() - t0) * 1000, 1), "ips": []}
    ips = sorted({i[4][0] for i in infos})
    return {"name": name, "ok": True, "ms": round((time.perf_counter() - t0) * 1000, 1), "ips": ips[:8]}


def http_check(url: str) -> dict:
    import urllib.request
    import ssl
    url = url.strip()
    if not re.match(r"^https?://", url):
        url = "https://" + url
    if not re.match(r"^https?://[A-Za-z0-9.\-]+(:\d+)?(/[^\s]*)?$", url):
        raise RuntimeError("رابط غير صحيح")
    t0 = time.perf_counter()
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 NetCenter"})
        with urllib.request.urlopen(req, timeout=10, context=ssl.create_default_context()) as r:
            body = r.read(200000)
            code = r.status
            final = r.geturl()
        title = (re.search(rb"<title[^>]*>(.*?)</title>", body, re.S | re.I) or [None, b""])[1].decode("utf-8", "ignore").strip()[:90]
        return {"url": url, "ok": 200 <= code < 400, "code": code, "ms": round((time.perf_counter() - t0) * 1000), "final": final, "title": title,
                "kb": round(len(body) / 1024, 1)}
    except Exception as e:
        code = getattr(e, "code", None)
        return {"url": url, "ok": False, "code": code, "ms": round((time.perf_counter() - t0) * 1000), "error": str(getattr(e, "reason", e))[:120]}


def traceroute(say, target: str) -> bool:
    target = re.sub(r"^https?://", "", (target or "").strip()).split("/")[0]
    if not re.match(r"^[A-Za-z0-9.\-]{1,253}$", target):
        say("عنوان غير صحيح")
        return False
    cmd = ["tracert", "-d", "-h", "20", "-w", "600", target] if IS_WIN else ["traceroute", "-n", "-m", "20", "-w", "1", target]
    say("تتبع المسار إلى " + target + " …")
    try:
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="ignore",
                             creationflags=CREATE_NO_WINDOW if IS_WIN else 0)
        for line in p.stdout:
            line = line.rstrip()
            if re.match(r"^\s*\d+\s", line):
                say(re.sub(r"\s{2,}", "  ", line.strip()))
        p.wait()
        return True
    except FileNotFoundError:
        say("أداة تتبع المسار غير متوفرة على هذا النظام")
        return False


# ------------------------------------------------------------ remote access (Cloudflare quick tunnel)
class Remote:
    def __init__(self):
        self.proc = None
        self.url = None
        self.started = None
        self.error = ""

    def exe(self):
        import shutil
        cands = [shutil.which("cloudflared"), os.path.expandvars(r"%ProgramFiles(x86)%\cloudflared\cloudflared.exe"),
                 os.path.expandvars(r"%ProgramFiles%\cloudflared\cloudflared.exe"),
                 os.path.join(os.path.dirname(os.path.abspath(__file__)), "tools", "cloudflared.exe")]
        return next((c for c in cands if c and os.path.exists(c)), None)

    def status(self) -> dict:
        running = self.proc is not None and self.proc.poll() is None
        if not running and self.proc is not None:
            self.proc, self.url = None, None
        return {"installed": bool(self.exe()), "running": running, "url": self.url if running else None, "since": self.started, "error": self.error}

    def install(self, say) -> bool:
        if not IS_WIN:
            say("التثبيت التلقائي متاح على ويندوز")
            return False
        say("تثبيت أداة الوصول الآمن (Cloudflare) عبر winget…")
        return ps_stream(say, "winget install --id Cloudflare.cloudflared -e --silent --accept-package-agreements --accept-source-agreements --disable-interactivity; exit $LASTEXITCODE", timeout=900)

    def start(self, port: int) -> dict:
        if self.status()["running"]:
            return self.status()
        exe = self.exe()
        if not exe:
            raise RuntimeError("أداة الوصول الآمن غير مثبتة")
        self.error = ""
        self.proc = subprocess.Popen([exe, "tunnel", "--no-autoupdate", "--url", f"http://localhost:{port}"],
                                     stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="ignore",
                                     creationflags=CREATE_NO_WINDOW if IS_WIN else 0)
        self.started = time.time()

        def read():
            for line in self.proc.stdout:
                m = re.search(r"https://[a-z0-9\-]+\.trycloudflare\.com", line)
                if m and not self.url:
                    self.url = m.group(0)
                if "ERR" in line and not self.url:
                    self.error = line.strip()[-160:]
        threading.Thread(target=read, daemon=True).start()
        for _ in range(60):
            if self.url or self.proc.poll() is not None:
                break
            time.sleep(0.5)
        if not self.url:
            self.stop()
            raise RuntimeError("تعذّر فتح الرابط الآمن" + (": " + self.error if self.error else " — تحقق من الإنترنت"))
        return self.status()

    def stop(self):
        if self.proc is not None:
            try:
                self.proc.terminate()
                self.proc.wait(5)
            except Exception:
                try:
                    self.proc.kill()
                except Exception:
                    pass
        self.proc, self.url, self.started = None, None, None


class DemoRemote(Remote):
    def __init__(self):
        super().__init__()
        self._inst = False
        self._on = False

    def status(self):
        return {"installed": self._inst, "running": self._on, "url": "https://blue-river-demo.trycloudflare.com" if self._on else None,
                "since": self.started, "error": ""}

    def install(self, say):
        for m in ["تنزيل cloudflared…", "تم التثبيت ✓"]:
            say(m); time.sleep(0.6)
        self._inst = True
        return True

    def start(self, port):
        if not self._inst:
            raise RuntimeError("أداة الوصول الآمن غير مثبتة")
        time.sleep(1.2)
        self._on, self.started = True, time.time()
        return self.status()

    def stop(self):
        self._on, self.started = False, None


# ------------------------------------------------------------ permanent link (ngrok static domain)
class NgrokRemote:
    """رابط ثابت لا يتغير: https://<اسمك>.ngrok-free.app يصل للبرنامج على السيرفر من أي مكان."""

    def __init__(self, cfg_get):
        self.cfg_get = cfg_get          # يعيد (token, domain)
        self.proc = None
        self.started = None
        self.error = ""

    def exe(self):
        import shutil
        cands = [shutil.which("ngrok"), os.path.expandvars(r"%LocalAppData%\Microsoft\WinGet\Links\ngrok.exe"),
                 os.path.join(os.path.dirname(os.path.abspath(__file__)), "tools", "ngrok.exe")]
        return next((c for c in cands if c and os.path.exists(c)), None)

    def url(self):
        tok, dom = self.cfg_get()
        return f"https://{dom}" if dom else None

    def status(self):
        running = self.proc is not None and self.proc.poll() is None
        if not running and self.proc is not None:
            self.proc = None
        tok, dom = self.cfg_get()
        return {"provider": "ngrok", "installed": bool(self.exe()), "configured": bool(tok and dom), "running": running,
                "url": self.url() if running else None, "domain": dom or "", "since": self.started, "error": self.error}

    def install(self, say) -> bool:
        if not IS_WIN:
            say("التثبيت التلقائي متاح على ويندوز")
            return False
        say("تثبيت ngrok عبر winget…")
        return ps_stream(say, "winget install --id Ngrok.Ngrok -e --silent --accept-package-agreements --accept-source-agreements --disable-interactivity; exit $LASTEXITCODE", timeout=900)

    def start(self, port: int) -> dict:
        if self.status()["running"]:
            return self.status()
        exe = self.exe()
        tok, dom = self.cfg_get()
        if not exe:
            raise RuntimeError("ngrok غير مثبت — اضغط «تثبيت»")
        if not (tok and dom):
            raise RuntimeError("أدخل رمز ngrok والنطاق الثابت أولاً")
        self.error = ""
        env = dict(os.environ, NGROK_AUTHTOKEN=tok)
        self.proc = subprocess.Popen([exe, "http", f"--url={dom}", str(port), "--log=stdout", "--log-format=logfmt"],
                                     stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="ignore", env=env,
                                     creationflags=CREATE_NO_WINDOW if IS_WIN else 0)
        self.started = time.time()
        ok = {"v": False}

        def read():
            for line in self.proc.stdout:
                if "started tunnel" in line or "url=https://" in line:
                    ok["v"] = True
                if "lvl=eror" in line or "ERR_NGROK" in line:
                    m = re.search(r'err="?([^"]+)', line)
                    self.error = (m.group(1) if m else line.strip())[-200:]
        threading.Thread(target=read, daemon=True).start()
        for _ in range(40):
            if ok["v"] or self.proc.poll() is not None:
                break
            time.sleep(0.5)
        if not ok["v"]:
            err = self.error
            self.stop()
            if "ERR_NGROK_4018" in err or "authtoken" in err.lower():
                err = "رمز ngrok غير صحيح"
            elif "ERR_NGROK_320" in err or "domain" in err.lower():
                err = "النطاق غير صحيح أو ليس من حسابك"
            raise RuntimeError("تعذّر فتح الرابط الثابت" + (": " + err if err else ""))
        return self.status()

    def stop(self):
        if self.proc is not None:
            try:
                self.proc.terminate(); self.proc.wait(5)
            except Exception:
                try:
                    self.proc.kill()
                except Exception:
                    pass
        self.proc, self.started = None, None


class DemoNgrok(NgrokRemote):
    def __init__(self, cfg_get):
        super().__init__(cfg_get)
        self._inst, self._on = False, False

    def status(self):
        tok, dom = self.cfg_get()
        return {"provider": "ngrok", "installed": self._inst, "configured": bool(tok and dom), "running": self._on,
                "url": f"https://{dom}" if self._on and dom else None, "domain": dom or "", "since": self.started, "error": ""}

    def install(self, say):
        for m in ["تنزيل ngrok…", "تم التثبيت ✓"]:
            say(m); time.sleep(0.6)
        self._inst = True
        return True

    def start(self, port):
        tok, dom = self.cfg_get()
        if not self._inst:
            raise RuntimeError("ngrok غير مثبت — اضغط «تثبيت»")
        if not (tok and dom):
            raise RuntimeError("أدخل رمز ngrok والنطاق الثابت أولاً")
        time.sleep(1)
        self._on, self.started = True, time.time()
        return self.status()

    def stop(self):
        self._on, self.started = False, None
