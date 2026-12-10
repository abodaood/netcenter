; Inno Setup 6 — مثبّت مركز الشبكة
#define AppVer GetEnv("NC_VERSION")
#if AppVer == ""
  #define AppVer "7.2.0"
#endif

[Setup]
AppId={{6F0C2B1E-8D4A-4C55-9B7E-3A1D5C000006}
AppName=NetCenter
AppVerName=NetCenter {#AppVer}
AppVersion={#AppVer}
AppPublisher=NetCenter
DefaultDirName={autopf}\NetCenter
DefaultGroupName=NetCenter
DisableProgramGroupPage=yes
PrivilegesRequired=admin
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
OutputDir=..\dist
OutputBaseFilename=NetCenter-Setup-{#AppVer}
SetupIconFile=..\web\netcenter.ico
UninstallDisplayIcon={app}\NetCenter.exe
Compression=lzma2/ultra64
SolidCompression=yes
WizardStyle=modern
CloseApplications=force

[Languages]
Name: "en"; MessagesFile: "compiler:Default.isl"

[Tasks]
Name: "desktopicon"; Description: "Desktop shortcut / اختصار على سطح المكتب"
Name: "autostart"; Description: "Run NetCenter server at logon (recommended) / تشغيل الخادم تلقائياً"
Name: "firewall"; Description: "Allow phones and PCs on the LAN (port 8080) / السماح لأجهزة الشبكة"

[Dirs]
Name: "{commonappdata}\NetCenter"; Permissions: users-modify

[Files]
Source: "..\dist\NetCenter\*"; DestDir: "{app}"; Flags: recursesubdirs ignoreversion createallsubdirs
; OpenVPN Community (GPLv2) — يُنزَّل من openvpn.net في خطوة البناء ويُثبَّت بصمت
Source: "..\dist\openvpn-amd64.msi"; DestDir: "{tmp}"; Flags: deleteafterinstall
Source: "licenses\OpenVPN-LICENSE.txt"; DestDir: "{app}\licenses"
Source: "licenses\OpenVPN-SOURCE.txt"; DestDir: "{app}\licenses"

[Icons]
Name: "{group}\NetCenter — مركز الشبكة"; Filename: "{app}\NetCenter.exe"
Name: "{group}\Uninstall NetCenter"; Filename: "{uninstallexe}"
Name: "{autodesktop}\مركز الشبكة"; Filename: "{app}\NetCenter.exe"; Tasks: desktopicon

[Code]
{ لا نثبّت OpenVPN إن كان موجوداً أصلاً (بأي معمارية) }
function OpenVPNMissing: Boolean;
begin
  Result := not (FileExists(ExpandConstant('{autopf}\OpenVPN\bin\openvpn.exe')) or
                 FileExists(ExpandConstant('{autopf32}\OpenVPN\bin\openvpn.exe')) or
                 RegKeyExists(HKLM, 'SOFTWARE\OpenVPN'));
end;

[Run]
Filename: "{sys}\msiexec.exe"; Parameters: "/i ""{tmp}\openvpn-amd64.msi"" /qn /norestart ADDLOCAL=OpenVPN,Drivers,Drivers.Wintun"; StatusMsg: "يثبّت OpenVPN المجاني (للـ VPN)…"; Check: OpenVPNMissing; Flags: waituntilterminated
Filename: "{sys}\schtasks.exe"; Parameters: "/Create /F /TN ""NetCenter Service"" /SC ONLOGON /RL HIGHEST /TR ""\""{app}\NetCenter.exe\"" --service"""; Flags: runhidden; Tasks: autostart
Filename: "{sys}\netsh.exe"; Parameters: "advfirewall firewall delete rule name=""NetCenter"""; Flags: runhidden; Tasks: firewall
Filename: "{sys}\netsh.exe"; Parameters: "advfirewall firewall add rule name=""NetCenter"" dir=in action=allow protocol=TCP localport=8080 profile=private,domain"; Flags: runhidden; Tasks: firewall
Filename: "{sys}\netsh.exe"; Parameters: "advfirewall firewall add rule name=""NetCenter"" dir=in action=allow protocol=ICMPv4 profile=private,domain"; Flags: runhidden; Tasks: firewall
Filename: "{sys}\schtasks.exe"; Parameters: "/Run /TN ""NetCenter Service"""; Flags: runhidden; Tasks: autostart
Filename: "{app}\NetCenter.exe"; Description: "Open NetCenter / فتح مركز الشبكة"; Flags: nowait postinstall skipifsilent

[UninstallRun]
Filename: "{sys}\schtasks.exe"; Parameters: "/End /TN ""NetCenter Service"""; Flags: runhidden; RunOnceId: "EndTask"
Filename: "{sys}\taskkill.exe"; Parameters: "/F /IM NetCenter.exe"; Flags: runhidden; RunOnceId: "Kill"
Filename: "{sys}\schtasks.exe"; Parameters: "/Delete /F /TN ""NetCenter Service"""; Flags: runhidden; RunOnceId: "DelTask"
Filename: "{sys}\netsh.exe"; Parameters: "advfirewall firewall delete rule name=""NetCenter"""; Flags: runhidden; RunOnceId: "DelFw"
