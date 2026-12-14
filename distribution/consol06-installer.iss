#define Product "QryptPath Desktop (review)"
[Setup]
AppId=QryptPath.Desktop.Consolidation06.Review
AppName={#Product}
AppVersion={#BuildVersion}
AppPublisher=QryptPath
DefaultDirName={localappdata}\Programs\QryptPath-Consolidation06-Review
DisableDirPage=yes
UsePreviousAppDir=no
PrivilegesRequired=lowest
ArchitecturesAllowed=x64os
ArchitecturesInstallIn64BitMode=x64os
MinVersion=10.0.17763
DisableProgramGroupPage=yes
WizardStyle=modern
OutputDir={#OutputPath}
OutputBaseFilename=QryptPath-C06-Review-Setup
Compression=lzma2
SolidCompression=yes
CloseApplications=no
RestartApplications=no
SetupLogging=yes
UninstallDisplayIcon={app}\versions\{#BuildVersion}\runtime\pythonw.exe
[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"
Name: "french"; MessagesFile: "compiler:Languages\French.isl"
[Files]
#include PayloadFiles
[UninstallDelete]
Type: files; Name: "{userprograms}\QryptPath Desktop (review).lnk"
[Code]
const
  ReparseFlag = $400;
function GetFileAttributesW(lpFileName: string): LongWord;
  external 'GetFileAttributesW@kernel32.dll stdcall';
function MoveFileExW(existing, destination: string; flags: LongWord): Boolean;
  external 'MoveFileExW@kernel32.dll stdcall';

function SafePath(Path: string): Boolean;
var Attr: LongWord;
begin
  Result := True;
  while Length(Path) > 3 do begin
    Attr := GetFileAttributesW(Path);
    if (Attr <> $FFFFFFFF) and ((Attr and ReparseFlag) <> 0) then begin
      Result := False;
      Exit;
    end;
    Path := ExtractFileDir(Path);
  end;
end;

function PrepareToInstall(var NeedsRestart: Boolean): string;
var Installed: Cardinal;
begin
  Result := '';
  if CompareText(ExpandConstant('{app}'), ExpandConstant('{localappdata}\Programs\QryptPath-Consolidation06-Review')) <> 0 then
    Result := 'Unsupported destination / Destination refusée.'
  else if not SafePath(ExpandConstant('{app}\versions\{#BuildVersion}')) or
          not SafePath(ExpandConstant('{userprograms}\QryptPath Desktop (review).lnk')) then
    Result := 'Reparse point refused / Point de réanalyse refusé.'
  else if not RegQueryDWordValue(HKLM64, 'SOFTWARE\Microsoft\VisualStudio\14.0\VC\Runtimes\x64', 'Installed', Installed) or (Installed <> 1) then
    Result := 'Microsoft Visual C++ x64 Redistributable is required / Le redistribuable Microsoft Visual C++ x64 est requis.';
end;

procedure CheckFile(Rel, Digest: string);
var Full: string;
begin
  Full := ExpandConstant('{app}\versions\{#BuildVersion}\') + Rel;
  if not SafePath(Full) or not FileExists(Full) or
     (CompareText(GetSHA256OfFile(Full), Digest) <> 0) then
    RaiseException('Payload integrity verification failed / Échec de vérification du paquet : ' + Rel);
end;

function CountInstalled(Path: string): Integer;
var FindRec: TFindRec; Item: string;
begin
  Result := 0;
  if not SafePath(Path) then RaiseException('Unsafe payload folder');
  if FindFirst(Path + '\*', FindRec) then begin
    try
      repeat
        if (FindRec.Name <> '.') and (FindRec.Name <> '..') then begin
          Item := Path + '\' + FindRec.Name;
          if (FindRec.Attributes and ReparseFlag) <> 0 then
            RaiseException('Unexpected redirected payload file');
          if (FindRec.Attributes and FILE_ATTRIBUTE_DIRECTORY) <> 0 then
            Result := Result + CountInstalled(Item)
          else
            Result := Result + 1;
        end;
      until not FindNext(FindRec);
    finally
      FindClose(FindRec);
    end;
  end;
end;

#include PayloadHashes

procedure CurStepChanged(Step: TSetupStep);
var TempName, LinkName, Dest, Work: string;
begin
  if Step <> ssPostInstall then Exit;
  CheckAll;
  Dest := ExpandConstant('{app}\versions\{#BuildVersion}\runtime\pythonw.exe');
  Work := ExtractFileDir(Dest);
  LinkName := ExpandConstant('{userprograms}\QryptPath Desktop (review).lnk');
  TempName := ExpandConstant('{userprograms}\QryptPath Desktop review ') + IntToStr(Random(2147483646)) + '.lnk';
  if not SafePath(LinkName) or not SafePath(TempName) or FileExists(TempName) then
    RaiseException('Unsafe shortcut destination / Destination du raccourci refusée.');
  CreateShellLink(TempName, '{#Product}', Dest, '-B -I -m qryptpath.main', Work, Dest, 0, SW_SHOWNORMAL);
  if not MoveFileExW(TempName, LinkName, 9) then begin
    DeleteFile(TempName);
    RaiseException('Could not publish shortcut / Publication du raccourci impossible.');
  end;
end;
