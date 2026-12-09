@echo off
chcp 65001 >nul
title مركز الشبكة - NetCenter
cd /d "%~dp0"
if not exist data mkdir data
echo.
echo  ==== مركز الشبكة NetCenter ====
echo.

rem ---- 1) find Python (installs it automatically if missing)
set "PY="
if exist ".venv\Scripts\python.exe" goto :run
for %%P in ("%LocalAppData%\Programs\Python\Python313\python.exe" "%LocalAppData%\Programs\Python\Python312\python.exe" "%LocalAppData%\Programs\Python\Python311\python.exe" "%ProgramFiles%\Python313\python.exe" "%ProgramFiles%\Python312\python.exe") do if exist %%P if not defined PY set "PY=%%~P"
if not defined PY ( py -3 --version >nul 2>&1 && set "PY=py -3" )
if not defined PY ( python --version >nul 2>&1 && python -c "import sys" >nul 2>&1 && set "PY=python" )
if not defined PY (
  echo  [1/3] Python غير مثبت - يثبّته البرنامج الآن تلقائياً، دقيقة أو دقيقتان...
  winget install -e --id Python.Python.3.12 --scope user --silent --accept-package-agreements --accept-source-agreements --disable-interactivity
  if exist "%LocalAppData%\Programs\Python\Python312\python.exe" set "PY=%LocalAppData%\Programs\Python\Python312\python.exe"
)
if not defined PY (
  echo.
  echo  [!] تعذّر تثبيت Python تلقائياً.
  echo      ثبّته يدوياً من python.org وفعّل خيار Add python.exe to PATH ثم شغّل هذا الملف مرة أخرى.
  echo.
  pause
  exit /b 1
)

rem ---- 2) private environment + libraries (first run only)
echo  [2/3] تجهيز البرنامج لأول مرة...
"%PY%" -m venv .venv 2>nul || %PY% -m venv .venv
if not exist ".venv\Scripts\python.exe" (
  echo  [!] تعذّر إنشاء بيئة البرنامج. & pause & exit /b 1
)

:run
".venv\Scripts\python.exe" -m pip install -q --disable-pip-version-check -r requirements.txt > data\install-log.txt 2>&1
if errorlevel 1 (
  echo.
  echo  [!] تعذّر تثبيت المكتبات. تأكد من اتصال الكمبيوتر بالإنترنت ثم أعد المحاولة.
  echo      التفاصيل في: data\install-log.txt
  echo.
  pause
  exit /b 1
)

rem ---- 3) start
echo  [3/3] تشغيل البرنامج...
echo.
".venv\Scripts\python.exe" netcenter.py %*
echo.
echo  توقف البرنامج. إذا ظهرت رسالة خطأ بالأعلى، صوّرها وأرسلها.
pause
