; Experimental local-only evaluation installer; not a service deployment.
; Build only from the exact candidate checked by the qualification workflow.
[Setup]
AppId=QryptPath.MSP.Local.AuditPreview
AppName=QryptPath MSP Local Preview
AppVersion=0.1.0-a10
AppPublisher=Maher Daoud-Brikci
AppPublisherURL=https://github.com/mmxb88/QryptPath
DefaultDirName={localappdata}\Programs\QryptPath-MSP-Local-Preview
DefaultGroupName=QryptPath MSP Local Preview
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
OutputDir=..\..\installer-out
OutputBaseFilename=QryptPath-MSP-Local-A10-Lab-Setup
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
UninstallDisplayIcon={app}\QryptPath-MSP-Local.exe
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
Source: "..\..\dist\QryptPath-MSP-Local\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs
Source: "..\..\LICENSE"; DestDir: "{app}"; Flags: ignoreversion

[Icons]
Name: "{group}\QryptPath MSP Local Preview"; Filename: "{app}\QryptPath-MSP-Local.exe"; Parameters: "--synthetic-only"; WorkingDir: "{app}"
Name: "{group}\Uninstall QryptPath MSP Local Preview"; Filename: "{uninstallexe}"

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
