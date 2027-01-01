; Installer for this build of App Sandbox. Built by build-viewer.ps1 -Installer, which passes Stage and AppVer.
; TestBuild makes a copy that installs without administrator rights, shortcuts or registry entries.
#ifndef Stage
  #error Run build-viewer.ps1 -Installer instead of compiling this file directly.
#endif
#define AppName "App Sandbox"
#define HelperTask "AppSandboxViewerHelper"

[Setup]
AppId={{E2A4B7C9-35D1-4F0A-8E6B-91C7D0F43A58}
AppName={#AppName}
AppVersion={#AppVer}
AppVerName={#AppName} {#AppVer}
AppPublisher=Local build of App Sandbox
VersionInfoVersion={#AppVer}
DefaultDirName={autopf}\{#AppName}
DisableProgramGroupPage=yes
DisableDirPage=auto
LicenseFile={#Stage}\LICENSE
SetupIconFile=..\src\app_win\appsandbox.ico
UninstallDisplayIcon={app}\AppSandbox.exe
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0.22000
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern
; App Sandbox holds this mutex while it runs. Ending it would cut off running VMs, so Setup asks the user to close it.
CloseApplications=no
#ifdef TestBuild
PrivilegesRequired=lowest
CreateUninstallRegKey=no
OutputBaseFilename=AppSandbox-test
#else
PrivilegesRequired=admin
AppMutex=Global\AppSandboxCoreHost
OutputBaseFilename=AppSandbox-{#AppVer}-setup
#endif

[Files]
Source: "{#Stage}\*"; DestDir: "{app}"; Flags: recursesubdirs createallsubdirs ignoreversion

[InstallDelete]
Type: filesandordirs; Name: "{app}\web"

#ifndef TestBuild
[Tasks]
Name: desktopicon; Description: "Create a &desktop shortcut"
Name: helperoff; Description: "Turn off App Sandbox Viewer &Helper (it moves the same viewer windows)"; Check: HelperInstalled

[Icons]
Name: "{autoprograms}\{#AppName}"; Filename: "{app}\AppSandbox.exe"; WorkingDir: "{app}"
Name: "{autodesktop}\{#AppName}"; Filename: "{app}\AppSandbox.exe"; WorkingDir: "{app}"; Tasks: desktopicon

[Run]
Filename: "{sys}\schtasks.exe"; Parameters: "/End /TN {#HelperTask}"; Flags: runhidden; Tasks: helperoff
Filename: "{sys}\schtasks.exe"; Parameters: "/Change /TN {#HelperTask} /DISABLE"; Flags: runhidden; Tasks: helperoff
Filename: "{app}\AppSandbox.exe"; WorkingDir: "{app}"; Description: "Start {#AppName}"; Flags: postinstall nowait skipifsilent runascurrentuser
#endif

; Undo what network drives changed on this PC: accounts, folder permissions, shares and firewall rules.
#ifndef TestBuild
[UninstallRun]
Filename: "{app}\AppSandbox.exe"; Parameters: "--remove-network-drive-access"; Flags: runhidden; RunOnceId: "NetworkDrives"
#endif

; Files that App Sandbox downloads or writes next to its program. VMs and settings are elsewhere and stay.
[UninstallDelete]
Type: filesandordirs; Name: "{app}\cuda"
Type: filesandordirs; Name: "{app}\d3dlayers"
Type: files; Name: "{app}\appsandbox.log"
Type: files; Name: "{app}\OpenSSH-Win64-*.msi"

[Code]
{ The first installer used the name "App Sandbox Viewer". Returns its uninstaller, if it is still installed. }
function OldUninstaller: String;
begin
#ifdef TestBuild
  Result := ExpandConstant('{param:olduninstaller}');
#else
  if not RegQueryStringValue(HKLM, 'SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\{6B0C1E52-7C0E-4B7D-9C38-5A4E2F7D1B21}_is1',
      'UninstallString', Result) then
    Result := '';
  Result := RemoveQuotes(Result);
#endif
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  Old: String;
  Code: Integer;
begin
  Result := '';
  Old := OldUninstaller;
  if (Old <> '') and FileExists(Old) then
    if not Exec(Old, '/VERYSILENT /SUPPRESSMSGBOXES /NORESTART', '', SW_HIDE, ewWaitUntilTerminated, Code) or (Code <> 0) then
      Result := 'The earlier "App Sandbox Viewer" could not be removed. Uninstall it in Windows Settings, then run Setup again.';
end;

#ifndef TestBuild
function HelperInstalled: Boolean;
var
  Code: Integer;
begin
  Result := Exec(ExpandConstant('{sys}\schtasks.exe'), '/Query /TN {#HelperTask}', '', SW_HIDE, ewWaitUntilTerminated, Code)
    and (Code = 0);
end;
#endif
