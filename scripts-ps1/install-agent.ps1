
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
