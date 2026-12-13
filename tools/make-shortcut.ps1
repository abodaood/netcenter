# ينشئ أيقونة NetCenter على سطح المكتب تفتح البرنامج كتطبيق مستقل (Edge/Chrome --app)
param([string]$Root = (Split-Path -Parent $PSScriptRoot))
$s = New-Object -ComObject WScript.Shell
$desk = [Environment]::GetFolderPath('Desktop')
$cands = @("${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe", "$env:ProgramFiles\Microsoft\Edge\Application\msedge.exe",
           "$env:ProgramFiles\Google\Chrome\Application\chrome.exe", "$env:LOCALAPPDATA\Google\Chrome\Application\chrome.exe")
$exe = $cands | Where-Object { Test-Path $_ } | Select-Object -First 1
$l = $s.CreateShortcut((Join-Path $desk 'NetCenter.lnk'))
if ($exe) { $l.TargetPath = $exe; $l.Arguments = '--app=http://localhost:8080/' } else { $l.TargetPath = 'http://localhost:8080/' }
$ico = Join-Path $Root 'web\netcenter.ico'
if (Test-Path $ico) { $l.IconLocation = $ico }
$l.Description = 'مركز الشبكة'
$l.Save()
Write-Host 'Shortcut OK'
