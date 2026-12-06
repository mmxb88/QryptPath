; QryptPath single-operator Windows pilot. Never install or remove client data.
[Setup]
AppId=QryptPath.MSP.Pilot
AppName=QryptPath MSP Pilot
AppVersion=0.1.0-pilot.1
AppPublisher=Maher Daoud-Brikci
AppPublisherURL=https://github.com/mmxb88/QryptPath
DefaultDirName={localappdata}\Programs\QryptPath-MSP
DefaultGroupName=QryptPath MSP
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
MinVersion=10.0
OutputDir=..\..\installer-out
OutputBaseFilename=QryptPath-MSP-Setup-win-x64
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
UninstallDisplayIcon={app}\QryptPath.exe
UninstallDisplayName=QryptPath MSP Pilot
CloseApplications=yes
RestartApplications=no
SetupLogging=yes
LicenseFile=..\..\LICENSE

[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"
Name: "french"; MessagesFile: "compiler:Languages\French.isl"

[Files]
Source: "..\..\dist\QryptPath\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\QryptPath MSP"; Filename: "{app}\QryptPath.exe"; WorkingDir: "{app}"
Name: "{group}\Uninstall QryptPath MSP"; Filename: "{uninstallexe}"
