@echo off
chcp 65001 >nul
net session >nul 2>&1 || ( echo  اضغط على الملف بالزر الأيمن واختر "تشغيل كمسؤول" & pause & exit /b 1 )
netsh advfirewall firewall delete rule name="NetCenter 8080" >nul 2>&1
netsh advfirewall firewall add rule name="NetCenter 8080" dir=in action=allow protocol=TCP localport=8080 profile=private,domain
echo  تم فتح المنفذ 8080 للشبكات الخاصة فقط. يمكن للأجهزة على الشبكة الآن فتح البرنامج.
pause
