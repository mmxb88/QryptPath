#define Product "QryptPath Desktop (C08 review)"
[Setup]
AppId=QryptPath.Desktop.Consolidation08.Review
AppName={#Product}
AppVersion={#BuildVersion}
AppPublisher=QryptPath
DefaultDirName={localappdata}\Programs\QryptPath-Consolidation08-Review
DisableDirPage=yes
UsePreviousAppDir=no
PrivilegesRequired=lowest
ArchitecturesAllowed=x64os
ArchitecturesInstallIn64BitMode=x64os
MinVersion=10.0.17763
DisableProgramGroupPage=yes
WizardStyle=modern
OutputDir={#OutputPath}
OutputBaseFilename=QryptPath-C08-Review-Setup
Compression=lzma2
SolidCompression=yes
CloseApplications=no
RestartApplications=no
SetupLogging=yes
SetupMutex=QryptPath-Desktop-Consolidation08-Setup
[Languages]
Name: "english"; MessagesFile: "compiler:Default.isl"
Name: "french"; MessagesFile: "compiler:Languages\French.isl"
[Files]
#include PayloadFiles
[Code]
const
  ReparseFlag = $400;
  VcKey = 'SOFTWARE\Microsoft\VisualStudio\14.0\VC\Runtimes\x64';
var
  Slot: string;
  SlotId: string;

function PayloadSlot(Param: string): string;
begin
  if Slot = '' then RaiseException('Payload location has not been reserved');
  Result := Slot;
end;

function QualifiedVC: Boolean;
var Installed, Major, Minor, Bld, Rbld: Cardinal;
begin
  Result := False;
  if not RegQueryDWordValue(HKLM64, VcKey, 'Installed', Installed) or (Installed <> 1) then Exit;
  if not RegQueryDWordValue(HKLM64, VcKey, 'Major', Major) or
     not RegQueryDWordValue(HKLM64, VcKey, 'Minor', Minor) or
     not RegQueryDWordValue(HKLM64, VcKey, 'Bld', Bld) or
     not RegQueryDWordValue(HKLM64, VcKey, 'Rbld', Rbld) then Exit;
  if (Major <> 14) or (Minor > 65535) or (Bld > 65535) or (Rbld > 65535) then Exit;
  Log(Format('Microsoft VC x64 registry version: %d.%d.%d.%d', [Major, Minor, Bld, Rbld]));
  { Conservative review baseline. Not a proven minimum for all components. }
  Result := (Minor > 52) or ((Minor = 52) and (Bld >= 37029));
end;

#ifdef C08FixtureOnly
procedure FixtureBarrier(Stage: string);
begin
  if ExpandConstant('{param:C08HOLD|}') <> Stage then Exit;
  Log('C08 fixture barrier: ' + Stage);
  Sleep(30000);
  RaiseException('C08 fixture barrier expired; process was not interrupted');
end;
#endif
procedure AfterFirstPayloadFile;
begin
#ifdef C08FixtureOnly
  FixtureBarrier('after-first-copy');
#endif
end;

function GetFileAttributesW(lpFileName: string): LongWord;
  external 'GetFileAttributesW@kernel32.dll stdcall';
function MoveFileExW(existing, destination: string; flags: LongWord): Boolean;
  external 'MoveFileExW@kernel32.dll stdcall';

#include OwnedEntries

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

#include "consol08-owned-slots.inc"

function PrepareToInstall(var NeedsRestart: Boolean): string;
var Parent, Candidate: string; I: Integer;
begin
  Result := '';
  if CompareText(ExpandConstant('{app}'), ExpandConstant('{localappdata}\Programs\QryptPath-Consolidation08-Review')) <> 0 then begin
    Result := 'Unsupported destination / Destination refusée.';
    Exit;
  end;
  Parent := VersionsRoot;
  if not SafePath(Parent) or not SafePath(ExpandConstant('{userprograms}\QryptPath Desktop (C08 review).lnk')) then begin
    Result := 'Reparse point refused / Point de réanalyse refusé.';
    Exit;
  end;
  if not QualifiedVC then begin
    Result := 'Microsoft Visual C++ v14 x64 Redistributable 14.52.37029.0 or newer is required for this review build / Le redistribuable Microsoft Visual C++ v14 x64 14.52.37029.0 ou ultérieur est requis pour cette version de revue.';
    Exit;
  end;
  if Slot <> '' then Exit;
  if not LockLifecycle then begin
    Result := 'Another QryptPath Setup or Uninstall is active';
    Exit;
  end;
  try
    RecoverOwned(False, True);
  except
    Result := 'Owned slot recovery refused: ' + GetExceptionMessage;
    Log(Result);
    Exit;
  end;
  if not ForceDirectories(Parent) or not ForceDirectories(JournalRoot) or
     not SafePath(Parent) or not SafePath(JournalRoot) then begin
    Result := 'Cannot create safe payload root / Dossier de destination non sécurisé.';
    Exit;
  end;
  for I := 1 to 16 do begin
    SlotId := 'qp8-' + IntToStr(Random(2147483646)) + '-' + IntToStr(Random(2147483646));
    Candidate := Parent + '\' + SlotId;
    if not SafePath(Candidate) or DirExists(Candidate) or FileExists(Candidate) or
       FileExists(RecordPath(SlotId, '.new')) or FileExists(RecordPath(SlotId, '.intent')) or
       FileExists(RecordPath(SlotId, '.committed')) then Continue;
    WriteIntent(SlotId, 'unbound');
#ifdef C08FixtureOnly
    FixtureBarrier('intent-durable');
#endif
    if not CreateDir(Candidate) or not SafePath(Candidate) then
      RaiseException('Journaled slot creation failed; untouched until recovery');
#ifdef C08FixtureOnly
    FixtureBarrier('before-identity-bind');
#endif
    WriteIntent(SlotId, DirectoryIdentity(Candidate));
    Slot := Candidate;
    Log('Reserved unique payload slot: ' + Slot);
    Exit;
  end;
  Result := 'Cannot reserve an unused payload slot / Impossible de réserver un emplacement inutilisé.';
end;

procedure CheckFile(Rel, Digest: string);
var Full: string;
begin
  Full := PayloadSlot('') + '\' + Rel;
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
#ifdef C08FixtureOnly
  FixtureBarrier('before-publish');
#endif
  Dest := PayloadSlot('') + '\runtime\pythonw.exe';
  Work := ExtractFileDir(Dest);
  LinkName := ActiveLink;
  TempName := TemporaryLink(SlotId);
  if not SafePath(LinkName) or not SafePath(TempName) or FileExists(TempName) then
    RaiseException('Unsafe shortcut destination / Destination du raccourci refusée.');
  CreateShellLink(TempName, '{#Product}', Dest, '-B -I -m qryptpath.main', Work, Dest, 0, SW_SHOWNORMAL);
  if not MoveFileExW(TempName, LinkName, 9) then begin
    DeleteFile(TempName);
    RaiseException('Could not publish shortcut / Publication du raccourci impossible.');
  end;
#ifdef C08FixtureOnly
  FixtureBarrier('after-publish');
#endif
  try
    PromoteIntent(SlotId);
  except
    { The shortcut is live. Do not request Inno rollback after the commit
      point; preserve the verified payload and reconcile its durable intent. }
    Log('Published slot journal promotion deferred: ' + GetExceptionMessage);
  end;
end;


function InitializeUninstall: Boolean;
begin
  Result := False;
  if not LockLifecycle then Exit;
  try
    RecoverOwned(True, False);
    Result := True;
  except
    Log('Owned slot validation/cleanup refused: ' + GetExceptionMessage);
  end;
end;

procedure CurUninstallStepChanged(Step: TUninstallStep);
begin
  { InitializeUninstall is pre-confirmation: validate only. }
  if Step = usUninstall then RecoverOwned(True, True);
end;
