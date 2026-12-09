@echo off
chcp 65001 >nul
net session >nul 2>&1
if errorlevel 1 (
  echo  يطلب صلاحية المسؤول لتشغيل البرنامج تلقائياً بصلاحيات كاملة...
  powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
  exit /b
)
cd /d "%~dp0"
schtasks /Create /F /TN "NetCenter" /SC ONLOGON /RL HIGHEST /TR "\"%~dp0Start-NetCenter.bat\" --no-browser" >nul
if errorlevel 1 ( echo  تعذر إنشاء المهمة المجدولة & pause & exit /b 1 )
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0tools\make-shortcut.ps1" -Root "%~dp0." >nul
netsh advfirewall firewall delete rule name="NetCenter 8080" >nul 2>&1
netsh advfirewall firewall add rule name="NetCenter 8080" dir=in action=allow protocol=TCP localport=8080 profile=private,domain >nul
echo.
echo  تم:
echo   - يعمل مركز الشبكة تلقائياً عند تسجيل الدخول لويندوز، بصلاحية المسؤول
echo   - أيقونة NetCenter على سطح المكتب تفتحه كتطبيق مستقل
echo   - فُتح المنفذ 8080 للشبكات الخاصة ليصل إليه الآيفون والأجهزة
pause
