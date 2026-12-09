"""
مركز الشبكة — ملف الربط (Join) لأجهزة ويندوز
ملف .bat واحد يشغّله المستخدم على جهازه بضغطة (مع موافقة المسؤول)، فيقوم بـ:
  1) ضبط الشبكة كخاصة وتفعيل اكتشاف الشبكة ومشاركة الملفات والطابعات (أسماء القواعد تعمل بأي لغة ويندوز)
  2) ضمّ الجهاز لمجموعة العمل
  3) حفظ بيانات الوصول للسيرفر وربط المجلدات المشتركة بحروف أقراص
  4) توصيل طابعات السيرفر (Point and Print: التعريف يُنزّل من السيرفر تلقائياً)
  5) (اختياري) تثبيت IP مخطط له مع رجوع تلقائي إن فشل الاتصال
  6) فحوص: الراوتر، السيرفر، منفذ المشاركة، الإنترنت، حالة الطابعات — ثم تقرير للبرنامج
الإعدادات تُضمَّن كـ JSON مرمّز base64 ولا تُدمج كنص داخل الأوامر.
"""
import base64
import json

PS = r'''
$ErrorActionPreference = 'Continue'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$C = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('__CFG__')) | ConvertFrom-Json
$base = "http://$($C.server):$($C.port)"
function Say($m, $c='Gray') { Write-Host ("  " + $m) -ForegroundColor $c }
function Ok($m) { Say ("[OK]  " + $m) 'Green' }
function Bad($m) { Say ("[!!]  " + $m) 'Yellow' }
Write-Host ""
Write-Host "  ===== NetCenter — ربط هذا الجهاز بشبكة $($C.workgroup) =====" -ForegroundColor Cyan
Write-Host ""
$R = [ordered]@{ token=$C.token; host=$env:COMPUTERNAME; user=$env:USERNAME; steps=@(); printers=@(); drives=@() }
function Step($n, $ok, $msg) { $script:R.steps += [ordered]@{ name=$n; ok=[bool]$ok; msg=[string]$msg }; if ($ok) { Ok "$n — $msg" } else { Bad "$n — $msg" } }

# --- identity
$nic = Get-NetIPConfiguration | Where-Object { $_.IPv4DefaultGateway -and $_.NetAdapter.Status -eq 'Up' } | Select-Object -First 1
$R.ip = [string]$nic.IPv4Address.IPAddress; $R.gateway = [string]$nic.IPv4DefaultGateway.NextHop
$R.mac = ([string]$nic.NetAdapter.MacAddress).Replace('-',':'); $R.iface = [string]$nic.InterfaceAlias
$os = Get-CimInstance Win32_OperatingSystem; $R.os = $os.Caption
$cs = Get-CimInstance Win32_ComputerSystem; $R.model = "$($cs.Manufacturer) $($cs.Model)"

# --- 1) network profile + sharing rules
try { Get-NetConnectionProfile | Where-Object { $_.NetworkCategory -ne 'DomainAuthenticated' } | Set-NetConnectionProfile -NetworkCategory Private -ErrorAction Stop; Step 'الشبكة' $true 'ضُبطت كشبكة خاصة' } catch { Step 'الشبكة' $false $_.Exception.Message }
try { Enable-NetFirewallRule -Group '@FirewallAPI.dll,-28502' -ErrorAction Stop; Enable-NetFirewallRule -Group '@FirewallAPI.dll,-32752' -ErrorAction SilentlyContinue
      Set-Service fdrespub -StartupType Automatic -ErrorAction SilentlyContinue; Start-Service fdrespub -ErrorAction SilentlyContinue
      Step 'المشاركة' $true 'تفعيل اكتشاف الشبكة ومشاركة الملفات والطابعات' } catch { Step 'المشاركة' $false $_.Exception.Message }

# --- 2) workgroup
$restart = $false
if ($cs.PartOfDomain) { Step 'مجموعة العمل' $false 'الجهاز منضم لنطاق Domain — لم يُغيَّر' }
elseif ($cs.Workgroup -eq $C.workgroup) { Step 'مجموعة العمل' $true "عضو في $($C.workgroup)" }
else { try { Add-Computer -WorkgroupName $C.workgroup -Force -WarningAction SilentlyContinue -ErrorAction Stop; $restart = $true; Step 'مجموعة العمل' $true "انضم إلى $($C.workgroup) (يلزم إعادة تشغيل)" } catch { Step 'مجموعة العمل' $false $_.Exception.Message } }
$R.workgroup = $C.workgroup

# --- 5) planned static IP (optional, with automatic rollback)
if ($C.static -and $R.mac) {
  try { $plan = Invoke-RestMethod -Uri "$base/api/agent/plan?t=$($C.token)&mac=$($R.mac)" -TimeoutSec 8 } catch { $plan = $null }
  if ($plan -and $plan.ip -and $plan.ip -ne $R.ip) {
    $idx = $nic.InterfaceIndex
    try {
      Remove-NetIPAddress -InterfaceIndex $idx -AddressFamily IPv4 -Confirm:$false -ErrorAction SilentlyContinue
      Remove-NetRoute -InterfaceIndex $idx -DestinationPrefix '0.0.0.0/0' -Confirm:$false -ErrorAction SilentlyContinue
      New-NetIPAddress -InterfaceIndex $idx -IPAddress $plan.ip -PrefixLength $plan.prefix -DefaultGateway $plan.gateway -ErrorAction Stop | Out-Null
      Set-DnsClientServerAddress -InterfaceIndex $idx -ServerAddresses $plan.dns
      Start-Sleep 4
      if (Test-Connection $plan.gateway -Count 2 -Quiet) { $R.ip = $plan.ip; Step 'IP ثابت' $true "تم تثبيت $($plan.ip)" }
      else { throw 'لا اتصال بالراوتر بعد التغيير' }
    } catch {
      Set-NetIPInterface -InterfaceIndex $idx -Dhcp Enabled -ErrorAction SilentlyContinue; Set-DnsClientServerAddress -InterfaceIndex $idx -ResetServerAddresses -ErrorAction SilentlyContinue
      Step 'IP ثابت' $false ("رجع للتلقائي (DHCP): " + $_.Exception.Message) }
  }
}

# --- 3) server access + mapped drives
if ($C.user -and $C.pass) { cmdkey /add:$($C.serverName) /user:"$($C.serverName)\$($C.user)" /pass:$($C.pass) | Out-Null; cmdkey /add:$($C.server) /user:"$($C.serverName)\$($C.user)" /pass:$($C.pass) | Out-Null; Step 'بيانات السيرفر' $true "حُفظت لحساب $($C.user)" }
foreach ($d in $C.drives) {
  $unc = "\\$($C.serverName)\$($d.share)"
  try { net use "$($d.letter):" /delete /y 2>$null | Out-Null
        $o = net use "$($d.letter):" $unc /persistent:yes 2>&1
        if ($LASTEXITCODE -ne 0) { $unc = "\\$($C.server)\$($d.share)"; $o = net use "$($d.letter):" $unc /persistent:yes 2>&1 }
        $ok = ($LASTEXITCODE -eq 0); $R.drives += [ordered]@{ letter=$d.letter; share=$d.share; ok=$ok }
        Step "القرص $($d.letter):" $ok $(if($ok){"مرتبط بـ $unc"}else{[string]$o}) } catch { Step "القرص $($d.letter):" $false $_.Exception.Message } }

# --- 4) printers from the server (driver comes from the server)
foreach ($p in $C.printers) {
  $conn = "\\$($C.serverName)\$p"
  try { if (-not (Get-Printer | Where-Object { $_.Name -like "*$p*" -and $_.Type -eq 'Connection' })) { Add-Printer -ConnectionName $conn -ErrorAction Stop }
        Step "الطابعة $p" $true 'موصولة (التعريف من السيرفر)' } catch {
    try { Add-Printer -ConnectionName "\\$($C.server)\$p" -ErrorAction Stop; Step "الطابعة $p" $true 'موصولة' } catch { Step "الطابعة $p" $false $_.Exception.Message } } }
if ($C.defaultPrinter) { try { $dp = Get-CimInstance Win32_Printer | Where-Object { $_.Name -like "*$($C.defaultPrinter)*" } | Select-Object -First 1; if ($dp) { Invoke-CimMethod -InputObject $dp -MethodName SetDefaultPrinter | Out-Null; Ok "الطابعة الافتراضية: $($dp.Name)" } } catch {} }

# --- 5b) shared programs on the server → desktop shortcuts
foreach ($ap in $C.apps) {
  try { $unc = $ap.path; if ($unc -notmatch '^\\\\') { $unc = "\\$($C.server)\$($ap.path.TrimStart('\'))" }
        $ws = New-Object -ComObject WScript.Shell; $dsk = [Environment]::GetFolderPath('CommonDesktopDirectory')
        $lnk = $ws.CreateShortcut((Join-Path $dsk ($ap.name + '.lnk'))); $lnk.TargetPath = $unc
        $lnk.WorkingDirectory = (Split-Path $unc -Parent); if ($ap.args) { $lnk.Arguments = $ap.args }; $lnk.Save()
        $ok = Test-Path $unc; Step "البرنامج $($ap.name)" $ok $(if($ok){"اختصار على سطح المكتب → $unc"}else{"أُنشئ الاختصار لكن المسار غير متاح الآن: $unc"}) } catch { Step "البرنامج $($ap.name)" $false $_.Exception.Message } }

# --- 5c) company databases → ODBC data sources (32 + 64 bit)
foreach ($o in $C.odbc) {
  try { $drv = (Get-OdbcDriver -Platform '64-bit' | Where-Object { $_.Name -match 'ODBC Driver \d+ for SQL Server' } | Sort-Object Name -Descending | Select-Object -First 1).Name
        if (-not $drv) { $drv = 'SQL Server' }
        $props = @("Server=$($o.server)", "Database=$($o.db)", 'TrustServerCertificate=Yes')
        if (-not $o.sqlUser) { $props += 'Trusted_Connection=Yes' }
        foreach ($pf in '64-bit','32-bit') { Remove-OdbcDsn -Name $o.name -DsnType System -Platform $pf -ErrorAction SilentlyContinue
          Add-OdbcDsn -Name $o.name -DriverName $drv -DsnType System -Platform $pf -SetPropertyValue $props -ErrorAction SilentlyContinue }
        $ok = [bool](Get-OdbcDsn -Name $o.name -DsnType System -ErrorAction SilentlyContinue)
        $port = [bool]((Test-NetConnection ($o.server -split '[\\,]')[0] -Port 1433 -WarningAction SilentlyContinue).TcpTestSucceeded)
        Step "قاعدة $($o.name)" $ok ("ODBC [$drv] → $($o.server) / $($o.db)" + $(if($port){' · المنفذ 1433 مفتوح'}else{' · تحذير: المنفذ 1433 لا يستجيب'})) } catch { Step "قاعدة $($o.name)" $false $_.Exception.Message } }

# --- 6) checks
$R.checks = [ordered]@{
  router  = [bool](Test-Connection $R.gateway -Count 1 -Quiet)
  server  = [bool](Test-Connection $C.server -Count 1 -Quiet)
  smb     = [bool]((Test-NetConnection $C.server -Port 445 -WarningAction SilentlyContinue).TcpTestSucceeded)
  internet= [bool]((Test-NetConnection 1.1.1.1 -Port 443 -WarningAction SilentlyContinue).TcpTestSucceeded)
}
foreach ($k in $R.checks.Keys) { if ($R.checks[$k]) { Ok "فحص $k" } else { Bad "فحص $k" } }
$R.printers = @(Get-Printer | ForEach-Object { [ordered]@{ name=$_.Name; status=[string]$_.PrinterStatus; type=[string]$_.Type; shared=[bool]$_.Shared; default=$false } })
try { $def = (Get-CimInstance Win32_Printer | Where-Object Default).Name; foreach ($x in $R.printers) { if ($x.name -eq $def) { $x.default = $true } } } catch {}
$R.restart = $restart

# --- report
try { Invoke-RestMethod -Uri "$base/api/agent/report" -Method Post -ContentType 'application/json; charset=utf-8' -Body ([Text.Encoding]::UTF8.GetBytes(($R | ConvertTo-Json -Depth 5))) -TimeoutSec 10 | Out-Null; Ok 'أُرسل التقرير إلى مركز الشبكة' }
catch { Bad ("تعذّر إرسال التقرير: " + $_.Exception.Message) }
Write-Host ""
if ($restart) { Write-Host "  أعد تشغيل الجهاز لإكمال الانضمام لمجموعة العمل." -ForegroundColor Cyan }
Write-Host "  انتهى. يمكنك إغلاق النافذة." -ForegroundColor Cyan
'''

BAT = r'''@echo off
chcp 65001 >nul
title NetCenter - ربط الجهاز
net session >nul 2>&1
if errorlevel 1 (
  echo  يطلب صلاحية المسؤول...
  powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
  exit /b
)
powershell -NoProfile -ExecutionPolicy Bypass -Command "$s=[IO.File]::ReadAllText('%~f0',[Text.Encoding]::UTF8); iex ($s.Substring($s.LastIndexOf('::PS::')+6))"
pause
exit /b
::PS::
'''


def build_join_bat(cfg: dict) -> bytes:
    b64 = base64.b64encode(json.dumps(cfg, ensure_ascii=False).encode("utf-8")).decode()
    body = BAT + PS.replace("__CFG__", b64)
    return body.replace("\r\n", "\n").replace("\n", "\r\n").encode("utf-8")
