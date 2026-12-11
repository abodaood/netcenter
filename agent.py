"""
مركز الشبكة — العميل الدائم لأجهزة ويندوز (NetCenter Agent)

يُثبَّت مرة واحدة على كل كمبيوتر عبر ملف NetCenter-Join.bat (بموافقة المسؤول)، وبعدها:
  • مهمة «NetCenter Agent» تعمل بحساب SYSTEM كل دقيقتين وعند الإقلاع:
      تسأل البرنامج الرئيسي عن الإعدادات المطلوبة لهذا الجهاز وتطبّق الفرق فقط:
      مجموعة العمل · IP ثابت/تلقائي (مع رجوع تلقائي) · الطابعات (لكل المستخدمين) ·
      اختصارات البرامج المشتركة · اتصالات ODBC · قواعد الجدار الناري للمشاركة · أوامر (إعادة تشغيل/تسمية/إيقاف)
      ثم ترسل تقريراً بحالة الجهاز.
  • مهمة «NetCenter User» تعمل للمستخدم عند الدخول وكل 10 دقائق:
      تربط المجلدات المشتركة كحروف أقراص وتضبط الطابعة الافتراضية.
لا تُدمج أي قيمة من الإعدادات كنص داخل الأوامر: كل شيء يُقرأ من JSON.
"""
import base64
import json

AGENT_VERSION = "7.4.3"

# ---------------------------------------------------------------- agent.ps1 (SYSTEM)
AGENT_PS = r'''
param([switch]$Show)
$ErrorActionPreference = 'Continue'
try { [Console]::OutputEncoding = [Text.Encoding]::UTF8 } catch {}
$Dir = Join-Path $env:ProgramData 'NetCenterAgent'
$C = Get-Content (Join-Path $Dir 'config.json') -Raw -Encoding UTF8 | ConvertFrom-Json
$StateFile = Join-Path $Dir 'state.json'
$St = @{ applied=''; printers=@(); odbc=''; apps=''; fw=$false; cmds=@(); t=0; pendingAt=0 }
if (Test-Path $StateFile) { try { $o = Get-Content $StateFile -Raw -Encoding UTF8 | ConvertFrom-Json; foreach ($p in $o.PSObject.Properties) { $St[$p.Name] = $p.Value } } catch {} }
$Steps = New-Object System.Collections.ArrayList
function Step($n, $ok, $msg) { [void]$Steps.Add([ordered]@{ name=$n; ok=[bool]$ok; msg=[string]$msg }); if ($Show) { $c = if ($ok) {'Green'} else {'Yellow'}; Write-Host ("  " + $(if($ok){'[OK] '}else{'[!!] '}) + "$n — $msg") -ForegroundColor $c } }
function Base { "http://$($C.server):$($C.port)" }
function Ident {
  $nic = Get-NetIPConfiguration -ErrorAction SilentlyContinue | Where-Object { $_.IPv4DefaultGateway -and $_.NetAdapter.Status -eq 'Up' } | Select-Object -First 1
  $r = [ordered]@{ nic=$nic; ip=[string]$nic.IPv4Address.IPAddress; gw=[string]$nic.IPv4DefaultGateway.NextHop; mac=([string]$nic.NetAdapter.MacAddress).Replace('-',':'); iface=[string]$nic.InterfaceAlias; idx=$nic.InterfaceIndex }
  $r.dhcp = $false; try { $r.dhcp = ((Get-NetIPInterface -InterfaceIndex $nic.InterfaceIndex -AddressFamily IPv4).Dhcp -eq 'Enabled') } catch {}
  return $r
}
$I = Ident
$cs = Get-CimInstance Win32_ComputerSystem
$q = "t=$([uri]::EscapeDataString($C.token))&mac=$([uri]::EscapeDataString($I.mac))&host=$([uri]::EscapeDataString($env:COMPUTERNAME))&v=__VER__"

# --- server discovery: the configured address, then the last known one by name
$D = $null
foreach ($srv in @($C.server, $C.serverName)) {
  if (-not $srv) { continue }
  try { $D = Invoke-RestMethod -Uri "http://$($srv):$($C.port)/api/agent/desired?$q" -TimeoutSec 12; if ($srv -ne $C.server) { $C.server = $srv }; break } catch { $D = $null }
}
if (-not $D) { if ($Show) { Write-Host '  تعذّر الوصول للبرنامج الرئيسي — سيُعاد المحاولة تلقائياً' -ForegroundColor Yellow }; exit 0 }
if ($D.server -and $D.server -ne $C.server) { $C.server = $D.server; ($C | ConvertTo-Json -Depth 5) | Set-Content (Join-Path $Dir 'config.json') -Encoding UTF8 }

$hash = [string]$D.hash
$full = ($hash -ne $St.applied) -or ((Get-Date).ToFileTimeUtc() - [int64]$St.t -gt 18000000000) -or $Show   # تغيّر الإعداد أو مرّ 30 دقيقة
$restart = $false

# --- إصلاح الشبكة يأتي أولاً: netsh int ip reset يمحو IP الثابت، لذلك نصفّر $St.applied و$St.fw لتُعاد التهيئة كاملة في نفس الدورة
foreach ($cmd in $D.commands) {
  if ($cmd.type -ne 'repair' -or (@($St.cmds) -contains $cmd.id)) { continue }
  try {
    ipconfig /flushdns | Out-Null
    ipconfig /release  | Out-Null
    ipconfig /renew    | Out-Null
    netsh int ip reset | Out-Null
    netsh winsock reset | Out-Null
    Get-NetConnectionProfile -ErrorAction SilentlyContinue | Where-Object { $_.NetworkCategory -ne 'DomainAuthenticated' } | Set-NetConnectionProfile -NetworkCategory Private -ErrorAction SilentlyContinue
    Enable-NetFirewallRule -Group '@FirewallAPI.dll,-28502' -ErrorAction SilentlyContinue
    Enable-NetFirewallRule -Group '@FirewallAPI.dll,-32752' -ErrorAction SilentlyContinue
    foreach ($s in 'fdrespub','FDResPub','SSDPSRV','upnphost','LanmanWorkstation','LanmanServer') { Set-Service $s -StartupType Automatic -ErrorAction SilentlyContinue; Start-Service $s -ErrorAction SilentlyContinue }
    Restart-Service Spooler -Force -ErrorAction SilentlyContinue
    $restart = $true
    $St.applied = ''; $St.fw = $false
    Step 'إصلاح الشبكة' $true 'أُصلحت — يلزم إعادة التشغيل لإتمام إعادة ضبط الشبكة'
  } catch { Step 'إصلاح الشبكة' $false $_.Exception.Message }
  $St.cmds = @($St.cmds) + $cmd.id
}
$full = ($hash -ne $St.applied) -or ((Get-Date).ToFileTimeUtc() - [int64]$St.t -gt 18000000000) -or $Show
$I = Ident

if ($full) {
  # 1) network profile + discovery/sharing rules (language-independent group ids)
  if (-not $St.fw -or $Show) {
    try { Get-NetConnectionProfile | Where-Object { $_.NetworkCategory -ne 'DomainAuthenticated' } | Set-NetConnectionProfile -NetworkCategory Private -ErrorAction Stop
          Enable-NetFirewallRule -Group '@FirewallAPI.dll,-28502' -ErrorAction SilentlyContinue; Enable-NetFirewallRule -Group '@FirewallAPI.dll,-32752' -ErrorAction SilentlyContinue
          foreach ($s in 'fdrespub','FDResPub','SSDPSRV','upnphost') { Set-Service $s -StartupType Automatic -ErrorAction SilentlyContinue; Start-Service $s -ErrorAction SilentlyContinue }
          $St.fw = $true; Step 'الشبكة' $true 'شبكة خاصة + اكتشاف الشبكة ومشاركة الملفات والطابعات' } catch { Step 'الشبكة' $false $_.Exception.Message }
  }

  # 2) workgroup
  if ($D.workgroup) {
    if ($cs.PartOfDomain) { Step 'مجموعة العمل' $false 'الجهاز في نطاق Domain — لا يُغيَّر' }
    elseif ($cs.Workgroup -eq $D.workgroup) { Step 'مجموعة العمل' $true "عضو في $($D.workgroup)" }
    else { try { Add-Computer -WorkgroupName $D.workgroup -Force -WarningAction SilentlyContinue -ErrorAction Stop; $restart = $true; Step 'مجموعة العمل' $true "انضم إلى $($D.workgroup) — يلزم إعادة التشغيل" } catch { Step 'مجموعة العمل' $false $_.Exception.Message } }
  }

  # 3) IP address (static with rollback, or back to automatic)
  if ($D.ip -and $I.idx) {
    if ($D.ip.mode -eq 'static' -and ($D.ip.ip -ne $I.ip -or $I.dhcp)) {
      $old = @{ ip=$I.ip; gw=$I.gw; dhcp=$I.dhcp }
      try {
        Set-NetIPInterface -InterfaceIndex $I.idx -Dhcp Disabled -ErrorAction SilentlyContinue
        Remove-NetIPAddress -InterfaceIndex $I.idx -AddressFamily IPv4 -Confirm:$false -ErrorAction SilentlyContinue
        Remove-NetRoute -InterfaceIndex $I.idx -DestinationPrefix '0.0.0.0/0' -Confirm:$false -ErrorAction SilentlyContinue
        New-NetIPAddress -InterfaceIndex $I.idx -IPAddress $D.ip.ip -PrefixLength ([int]$D.ip.prefix) -DefaultGateway $D.ip.gateway -ErrorAction Stop | Out-Null
        Set-DnsClientServerAddress -InterfaceIndex $I.idx -ServerAddresses @($D.ip.dns) -ErrorAction SilentlyContinue
        $ok = $false; for ($k=0; $k -lt 6; $k++) { Start-Sleep 2; if (Test-Connection $D.ip.gateway -Count 1 -Quiet) { $ok = $true; break } }
        if (-not $ok) { throw 'لا اتصال بالراوتر بالعنوان الجديد' }
        Step 'عنوان IP' $true "ثابت $($D.ip.ip)"
      } catch {
        Remove-NetIPAddress -InterfaceIndex $I.idx -AddressFamily IPv4 -Confirm:$false -ErrorAction SilentlyContinue
        Remove-NetRoute -InterfaceIndex $I.idx -DestinationPrefix '0.0.0.0/0' -Confirm:$false -ErrorAction SilentlyContinue
        Set-NetIPInterface -InterfaceIndex $I.idx -Dhcp Enabled -ErrorAction SilentlyContinue; Set-DnsClientServerAddress -InterfaceIndex $I.idx -ResetServerAddresses -ErrorAction SilentlyContinue
        ipconfig /renew | Out-Null
        Step 'عنوان IP' $false ("رجع للتلقائي: " + $_.Exception.Message) }
    } elseif ($D.ip.mode -eq 'dhcp' -and -not $I.dhcp) {
      try { Remove-NetRoute -InterfaceIndex $I.idx -DestinationPrefix '0.0.0.0/0' -Confirm:$false -ErrorAction SilentlyContinue
            Set-NetIPInterface -InterfaceIndex $I.idx -Dhcp Enabled -ErrorAction Stop; Set-DnsClientServerAddress -InterfaceIndex $I.idx -ResetServerAddresses
            ipconfig /renew | Out-Null; Step 'عنوان IP' $true 'تلقائي من الراوتر (DHCP)' } catch { Step 'عنوان IP' $false $_.Exception.Message }
    }
  }

  # 4) printers — machine-wide connections (all users), driver comes from the server
  $want = @($D.printers | ForEach-Object { [string]$_ })
  foreach ($p in $want) {
    $parts = $p.TrimStart('\').Split('\'); $key = "HKLM:\SYSTEM\CurrentControlSet\Control\Print\Connections\,,$($parts[0]),$($parts[1])"
    if ($parts[0] -ieq $env:COMPUTERNAME) { Step "الطابعة $($parts[1])" $true 'على هذا الجهاز (السيرفر)'; continue }
    if (Test-Path $key) { Step "الطابعة $($parts[1])" $true 'موصولة لكل المستخدمين'; continue }
    $r = Start-Process rundll32.exe -ArgumentList @('printui.dll,PrintUIEntry', '/ga', '/q', "/n$p") -Wait -PassThru -WindowStyle Hidden
    Start-Sleep 2
    if (Test-Path $key) { Step "الطابعة $($parts[1])" $true 'أُضيفت لكل المستخدمين' } else { Step "الطابعة $($parts[1])" $false "تعذّر التوصيل بـ $p (تأكد أن الطابعة مشتركة وأن التعريف مسموح)" }
  }
  foreach ($p in @($St.printers)) {
    if ($p -and ($want -notcontains $p)) { Start-Process rundll32.exe -ArgumentList @('printui.dll,PrintUIEntry', '/gd', '/q', "/n$p") -Wait -WindowStyle Hidden; Step 'إزالة طابعة' $true $p }
  }
  if ($want.Count -or @($St.printers).Count) { Restart-Service Spooler -Force -ErrorAction SilentlyContinue }
  $St.printers = $want

  # 5) shared programs → shortcuts on the public desktop
  $ah = ($D.apps | ConvertTo-Json -Compress -Depth 3)
  if ($ah -ne $St.apps -or $Show) {
    $dsk = [Environment]::GetFolderPath('CommonDesktopDirectory')
    foreach ($ap in $D.apps) {
      try { $ws = New-Object -ComObject WScript.Shell; $lnk = $ws.CreateShortcut((Join-Path $dsk ($ap.name + '.lnk'))); $lnk.TargetPath = $ap.unc
            $lnk.WorkingDirectory = (Split-Path $ap.unc -Parent); if ($ap.args) { $lnk.Arguments = $ap.args }; $lnk.Save()
            Step "البرنامج $($ap.name)" $true $ap.unc } catch { Step "البرنامج $($ap.name)" $false $_.Exception.Message } }
    $St.apps = $ah
  }

  # 6) company databases → ODBC system DSNs (64 + 32 bit)
  $oh = ($D.odbc | ConvertTo-Json -Compress -Depth 3)
  if ($oh -ne $St.odbc -or $Show) {
    foreach ($o in $D.odbc) {
      try { $drv = (Get-OdbcDriver -Platform '64-bit' | Where-Object { $_.Name -match 'ODBC Driver \d+ for SQL Server' } | Sort-Object Name -Descending | Select-Object -First 1).Name
            if (-not $drv) { $drv = 'SQL Server' }
            $props = @("Server=$($o.server)", "Database=$($o.db)", 'Trusted_Connection=Yes', 'TrustServerCertificate=Yes')
            foreach ($pf in '64-bit','32-bit') { Remove-OdbcDsn -Name $o.name -DsnType System -Platform $pf -ErrorAction SilentlyContinue
              Add-OdbcDsn -Name $o.name -DriverName $drv -DsnType System -Platform $pf -SetPropertyValue $props -ErrorAction SilentlyContinue }
            Step "قاعدة $($o.name)" ([bool](Get-OdbcDsn -Name $o.name -DsnType System -ErrorAction SilentlyContinue)) "ODBC → $($o.server) / $($o.db)" } catch { Step "قاعدة $($o.name)" $false $_.Exception.Message } }
    $St.odbc = $oh
  }
  $St.applied = $hash; $St.t = (Get-Date).ToFileTimeUtc()
}

# --- commands from the main program (each runs once)
$done = @()
foreach ($cmd in $D.commands) {
  if (@($St.cmds) -contains $cmd.id) { $done += $cmd.id; continue }
  try {
    switch ($cmd.type) {
      'restart'  { shutdown.exe /r /t 60 /c "NetCenter: إعادة تشغيل خلال دقيقة لتطبيق الإعدادات" | Out-Null; Step 'إعادة التشغيل' $true 'خلال دقيقة' }
      'shutdown' { shutdown.exe /s /t 60 /c "NetCenter: إيقاف التشغيل خلال دقيقة" | Out-Null; Step 'إيقاف التشغيل' $true 'خلال دقيقة' }
      'cancel'   { shutdown.exe /a | Out-Null; Step 'إلغاء' $true 'أُلغي أمر الإيقاف' }
      'rename'   { Rename-Computer -NewName $cmd.name -Force -ErrorAction Stop; $restart = $true; Step 'اسم الجهاز' $true "$($cmd.name) — يلزم إعادة التشغيل" }
      'desc'     { Set-CimInstance -Query 'SELECT * FROM Win32_OperatingSystem' -Property @{ Description = [string]$cmd.text } -ErrorAction Stop; Step 'وصف الجهاز' $true $cmd.text }
      'flushdns' { ipconfig /flushdns | Out-Null; ipconfig /renew | Out-Null; Step 'تحديث الشبكة' $true 'DNS + DHCP' }
      'apply'    { $St.applied = ''; Step 'إعادة التطبيق' $true 'في الدورة القادمة' }
      'uninstall' { schtasks.exe /Delete /F /TN 'NetCenter Agent' | Out-Null; schtasks.exe /Delete /F /TN 'NetCenter User' | Out-Null; Step 'إزالة العميل' $true 'تمت' }
    }
  } catch { Step "أمر $($cmd.type)" $false $_.Exception.Message }
  $done += $cmd.id
}
$St.cmds = @($done)

# --- report
$cs = Get-CimInstance Win32_ComputerSystem; $os = Get-CimInstance Win32_OperatingSystem
$boot = ([datetime]$os.LastBootUpTime).ToFileTimeUtc()
if ($restart) { $St.pendingAt = (Get-Date).ToFileTimeUtc() }
if ($St.pendingAt -and [int64]$St.pendingAt -lt [int64]$boot) { $St.pendingAt = 0 }
$pending = [bool]$St.pendingAt -or (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending')
$I = Ident
$prn = @(Get-Printer -ErrorAction SilentlyContinue | ForEach-Object { [ordered]@{ name=$_.Name; type=[string]$_.Type; status=[string]$_.PrinterStatus; shared=[bool]$_.Shared } })
$dsk = Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='$($env:SystemDrive)'" -ErrorAction SilentlyContinue
$R = [ordered]@{ token=$C.token; agent='__VER__'; host=$env:COMPUTERNAME; mac=$I.mac; ip=$I.ip; gateway=$I.gw; iface=$I.iface; dhcp=$I.dhcp
  workgroup=$cs.Workgroup; domain=[bool]$cs.PartOfDomain; os=$os.Caption; model="$($cs.Manufacturer) $($cs.Model)"; user=[string]$cs.UserName
  ram=[math]::Round($cs.TotalPhysicalMemory/1GB,1); uptime=[int]((Get-Date) - [datetime]$os.LastBootUpTime).TotalMinutes
  disk_free_gb=[math]::Round(($dsk.FreeSpace/1GB),1); disk_pct=[int](100*($dsk.Size-$dsk.FreeSpace)/[math]::Max(1,$dsk.Size))
  restart=[bool]$pending; printers=$prn; applied=$St.applied; done=@($done); full=[bool]$full
  steps=@($Steps); checks=[ordered]@{ router=[bool](Test-Connection $I.gw -Count 1 -Quiet); server=$true; internet=[bool](Test-Connection 1.1.1.1 -Count 1 -Quiet) } }
try { Invoke-RestMethod -Uri "$(Base)/api/agent/report" -Method Post -ContentType 'application/json; charset=utf-8' -Body ([Text.Encoding]::UTF8.GetBytes(($R | ConvertTo-Json -Depth 6))) -TimeoutSec 10 | Out-Null } catch {}
($St | ConvertTo-Json -Depth 5) | Set-Content $StateFile -Encoding UTF8
'''

# ---------------------------------------------------------------- user.ps1 (logged-on user)
USER_PS = r'''
$ErrorActionPreference = 'SilentlyContinue'
$Dir = Join-Path $env:ProgramData 'NetCenterAgent'
$C = Get-Content (Join-Path $Dir 'config.json') -Raw -Encoding UTF8 | ConvertFrom-Json
$mac = ''; try { $mac = ([string](Get-NetIPConfiguration | Where-Object { $_.IPv4DefaultGateway -and $_.NetAdapter.Status -eq 'Up' } | Select-Object -First 1).NetAdapter.MacAddress).Replace('-',':') } catch {}
try { $U = Invoke-RestMethod -Uri "http://$($C.server):$($C.port)/api/agent/user?t=$([uri]::EscapeDataString($C.token))&mac=$([uri]::EscapeDataString($mac))" -TimeoutSec 10 } catch { exit 0 }
$LF = Join-Path $env:LOCALAPPDATA 'NetCenter-drives.json'
$old = @(); if (Test-Path $LF) { $old = @(Get-Content $LF -Raw | ConvertFrom-Json) }
if ($U.user -and $U.pass) { foreach ($h in @($U.server, $U.serverName)) { if ($h) { cmdkey.exe /add:$h /user:"$($U.serverName)\$($U.user)" /pass:$($U.pass) | Out-Null } } }
$now = @()
foreach ($d in $U.drives) {
  $L = "$($d.letter):"; $now += $d.letter
  $cur = (Get-CimInstance Win32_MappedLogicalDisk -Filter "DeviceID='$L'" -ErrorAction SilentlyContinue).ProviderName
  if ($cur -and ($cur -ieq $d.unc -or $cur -ieq $d.unc2)) { continue }
  net.exe use $L /delete /y 2>$null | Out-Null
  net.exe use $L $d.unc /persistent:yes 2>$null | Out-Null
  if ($LASTEXITCODE -ne 0 -and $d.unc2) { net.exe use $L $d.unc2 /persistent:yes 2>$null | Out-Null }
  try { (New-Object -ComObject Shell.Application).NameSpace("$L\").Self.Name = $d.label } catch {}
}
foreach ($l in $old) { if ($now -notcontains $l) { net.exe use "$($l):" /delete /y 2>$null | Out-Null } }
($now | ConvertTo-Json) | Set-Content $LF
if ($U.default) { $p = Get-CimInstance Win32_Printer | Where-Object { $_.Name -like "*$($U.default)*" } | Select-Object -First 1; if ($p -and -not $p.Default) { Invoke-CimMethod -InputObject $p -MethodName SetDefaultPrinter | Out-Null } }
'''

HIDDEN_VBS = 'CreateObject("WScript.Shell").Run "powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File """ & WScript.Arguments(0) & """", 0, False\r\n'

# ---------------------------------------------------------------- installer (inside the .bat)
INSTALL_PS = r'''
$ErrorActionPreference = 'Continue'
try { [Console]::OutputEncoding = [Text.Encoding]::UTF8 } catch {}
$B = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('__PKG__')) | ConvertFrom-Json
Write-Host ''
Write-Host '  ===== NetCenter — تثبيت عميل مركز الشبكة على هذا الجهاز =====' -ForegroundColor Cyan
Write-Host ''
$Dir = Join-Path $env:ProgramData 'NetCenterAgent'
New-Item -ItemType Directory -Force -Path $Dir | Out-Null
foreach ($f in $B.files.PSObject.Properties) { [IO.File]::WriteAllText((Join-Path $Dir $f.Name), [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($f.Value)), (New-Object Text.UTF8Encoding $true)) }
icacls $Dir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' | Out-Null
$ps = 'powershell.exe'
$a = New-ScheduledTaskAction -Execute $ps -Argument ('-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File "' + (Join-Path $Dir 'agent.ps1') + '"')
$t1 = New-ScheduledTaskTrigger -AtStartup
$t2 = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 2)
$set = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -StartWhenAvailable -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 10)
Register-ScheduledTask -TaskName 'NetCenter Agent' -Action $a -Trigger @($t1,$t2) -Settings $set -Principal (New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -RunLevel Highest) -Force | Out-Null
$ua = New-ScheduledTaskAction -Execute 'wscript.exe' -Argument ('"' + (Join-Path $Dir 'hidden.vbs') + '" "' + (Join-Path $Dir 'user.ps1') + '"')
$u1 = New-ScheduledTaskTrigger -AtLogOn
$u2 = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(1) -RepetitionInterval (New-TimeSpan -Minutes 10)
Register-ScheduledTask -TaskName 'NetCenter User' -Action $ua -Trigger @($u1,$u2) -Settings $set -Principal (New-ScheduledTaskPrincipal -GroupId 'S-1-5-32-545' -RunLevel Limited) -Force | Out-Null
Write-Host '  [OK] ثُبّت العميل — يعمل تلقائياً كل دقيقتين وعند تشغيل الجهاز' -ForegroundColor Green
Write-Host '  يطبّق الآن إعدادات الشبكة…' -ForegroundColor Gray
& (Join-Path $Dir 'agent.ps1') -Show
Start-ScheduledTask -TaskName 'NetCenter User' -ErrorAction SilentlyContinue
Write-Host ''
Write-Host '  انتهى. من الآن يُدار هذا الجهاز من مركز الشبكة دون الحاجة لتشغيل هذا الملف مرة أخرى.' -ForegroundColor Cyan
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


def _b64(s: str) -> str:
    return base64.b64encode(s.encode("utf-8")).decode()


def agent_files(cfg: dict) -> dict:
    """ملفات العميل: config.json (server/port/token/serverName) + السكربتات."""
    conf = {k: cfg.get(k) for k in ("server", "serverName", "port", "token")}
    return {"config.json": json.dumps(conf, ensure_ascii=False),
            "agent.ps1": AGENT_PS.replace("__VER__", AGENT_VERSION),
            "user.ps1": USER_PS,
            "hidden.vbs": HIDDEN_VBS}


def build_join_bat(cfg: dict) -> bytes:
    pkg = {"files": {name: _b64(body) for name, body in agent_files(cfg).items()}}
    b64 = base64.b64encode(json.dumps(pkg, ensure_ascii=False).encode("utf-8")).decode()
    body = BAT + INSTALL_PS.replace("__PKG__", b64)
    return body.replace("\r\n", "\n").replace("\n", "\r\n").encode("utf-8")
