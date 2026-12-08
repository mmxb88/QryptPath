; Experimental local-only evaluation installer; not a service deployment.
; Build only from the exact candidate checked by the qualification workflow.
[Setup]
AppId=QryptPath.Offline.Planner.Lab
AppName=QryptPath Planner — qualification
AppVersion=0.1.0-planner-r1
AppPublisher=Maher Daoud-Brikci
AppPublisherURL=https://github.com/mmxb88/QryptPath
DefaultDirName={localappdata}\Programs\QryptPath-Planner-Lab
DefaultGroupName=QryptPath Planner — qualification
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
OutputDir=..\..\installer-out
OutputBaseFilename=QryptPath-Planner-Lab-Setup
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
UninstallDisplayIcon={app}\QryptPath.exe
CloseApplications=no
RestartApplications=no
SetupLogging=yes
LicenseFile=..\..\LICENSE
Uninstallable=yes
AllowNoIcons=yes
; No service registration, file associations, auto-start or data deletion.

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"
Name: "french"; MessagesFile: "compiler:Languages\French.isl"

[Files]
Source: "..\..\dist\QryptPath\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\QryptPath Planner — qualification"; Filename: "{app}\QryptPath.exe"; WorkingDir: "{app}"
Name: "{group}\Uninstall QryptPath Planner — qualification"; Filename: "{uninstallexe}"

[Code]
function NextButtonClick(CurPageID: Integer): Boolean;
begin
  Result := True;
  if CurPageID = wpSelectDir then
  begin
    if DirExists(ExpandConstant('{app}')) then
    begin
      MsgBox('Choose a new, unused installation directory. Existing directories are not supported by this laboratory installer.', mbError, MB_OK);
      Result := False;
    end;
  end;
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
begin
  Result := '';
  if DirExists(ExpandConstant('{app}')) then
    Result := 'Existing installation directory refused. Choose a new, unused directory.';
end;
