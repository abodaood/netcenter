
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
