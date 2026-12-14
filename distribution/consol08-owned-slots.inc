{ The private per-user install root is trusted. This is integrity, not an ACL or
  authentication boundary against another process running under the same user. }
type
  TSlotFileInfo = record
    Attributes, CreationLow, CreationHigh, AccessLow, AccessHigh, WriteLow, WriteHigh,
    VolumeSerial, SizeHigh, SizeLow, Links, FileIdHigh, FileIdLow: LongWord;
  end;
var
  LifecycleMutex: THandle;

function CreateMutexW(Attrs: LongWord; Owner: Boolean; Name: string): THandle;
  external 'CreateMutexW@kernel32.dll stdcall';
function WaitForSingleObject(H: THandle; Milliseconds: LongWord): LongWord;
  external 'WaitForSingleObject@kernel32.dll stdcall';
function CloseHandle(H: THandle): Boolean;
  external 'CloseHandle@kernel32.dll stdcall';
function CreateFileW(Name: string; Access, Share, Security, Creation, Flags, Template: LongWord): THandle;
  external 'CreateFileW@kernel32.dll stdcall';
function FlushFileBuffers(H: THandle): Boolean;
  external 'FlushFileBuffers@kernel32.dll stdcall';
function GetFileInformationByHandle(H: THandle; var Info: TSlotFileInfo): Boolean;
  external 'GetFileInformationByHandle@kernel32.dll stdcall';

function Hex32(Value: LongWord): string;
var I: Integer; Digits: string;
begin
  Result := '';
  Digits := '0123456789ABCDEF';
  for I := 1 to 8 do begin
    Result := Digits[(Value and 15) + 1] + Result;
    Value := Value shr 4;
  end;
end;

function DirectoryIdentity(Path: string): string;
var H: THandle; Info: TSlotFileInfo;
begin
  { OPEN_EXISTING; BACKUP_SEMANTICS | OPEN_REPARSE_POINT; share R/W/delete. }
  H := CreateFileW(Path, 0, 7, 0, 3, $02200000, 0);
  if H = THandle(-1) then RaiseException('Unable to open slot directory for NTFS identity');
  try
    if not GetFileInformationByHandle(H, Info) or
       ((Info.Attributes and FILE_ATTRIBUTE_DIRECTORY) = 0) or ((Info.Attributes and ReparseFlag) <> 0) or
       ((Info.FileIdHigh = 0) and (Info.FileIdLow = 0)) then
      RaiseException('Slot directory identity unavailable or unsafe');
    Result := Hex32(Info.VolumeSerial) + Hex32(Info.FileIdHigh) + Hex32(Info.FileIdLow);
  finally
    CloseHandle(H);
  end;
end;

function LockLifecycle: Boolean;
var Code: LongWord;
begin
  if LifecycleMutex <> 0 then begin Result := True; Exit; end;
  LifecycleMutex := CreateMutexW(0, False, 'Global\QryptPath-C08-Owned-Slot-Lifecycle');
  Result := False;
  if LifecycleMutex = 0 then Exit;
  Code := WaitForSingleObject(LifecycleMutex, 0);
  Result := (Code = 0) or (Code = $80);
  if not Result then begin CloseHandle(LifecycleMutex); LifecycleMutex := 0; end;
  { Process termination closes the handle; an abandoned mutex can be recovered. }
end;

function VersionsRoot: string;
begin
  Result := ExpandConstant('{app}\versions');
end;

function JournalRoot: string;
begin
  Result := ExpandConstant('{app}\owned-slots');
end;

function RecordPath(Id, Extension: string): string;
begin
  Result := JournalRoot + '\' + Id + Extension;
end;

function ActiveLink: string;
begin
  Result := ExpandConstant('{userprograms}\QryptPath Desktop (C08 review).lnk');
end;

function TemporaryLink(Id: string): string;
begin
  Result := ExpandConstant('{userprograms}\QryptPath Desktop (C08 staging ') + Id + ').lnk';
end;

procedure RequireSafe(Path: string);
begin
  if not SafePath(Path) then RaiseException('Redirected path; recovery stopped');
end;

function ValidId(Id: string): Boolean;
var I, Hyphens: Integer;
begin
  Result := False;
  if (Length(Id) < 7) or (Length(Id) > 26) or (Copy(Id, 1, 4) <> 'qp8-') then Exit;
  Hyphens := 0;
  for I := 5 to Length(Id) do begin
    if Id[I] = '-' then begin
      if (I = 5) or (I = Length(Id)) then Exit;
      Hyphens := Hyphens + 1;
    end else if (Id[I] < '0') or (Id[I] > '9') then Exit;
  end;
  Result := Hyphens = 1;
end;

function ValidRelative(Rel: string): Boolean;
var I, Start: Integer; Part: string;
begin
  Result := False;
  if (Length(Rel) < 1) or (Length(Rel) > 220) then Exit;
  Start := 1;
  Rel := Rel + '\';
  for I := 1 to Length(Rel) do begin
    if Rel[I] = '\' then begin
      Part := Copy(Rel, Start, I - Start);
      if (Part = '') or (Part = '.') or (Part = '..') then Exit;
      if (Part[Length(Part)] = '.') or (Part[Length(Part)] = ' ') then Exit;
      Start := I + 1;
    end else if Pos(Rel[I], 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_. +@(),!-') = 0 then Exit;
  end;
  Result := True;
end;

function ValidDigest(Hash: string): Boolean;
var I: Integer;
begin
  Result := False;
  if Length(Hash) <> 64 then Exit;
  for I := 1 to 64 do
    if Pos(Hash[I], '0123456789abcdef') = 0 then Exit;
  Result := True;
end;

procedure FlushJournal(Name: string);
var H: THandle;
begin
  { GENERIC_WRITE; share read; OPEN_EXISTING; FILE_ATTRIBUTE_NORMAL. }
  H := CreateFileW(Name, $40000000, 1, 0, 3, $80, 0);
  if H = THandle(-1) then RaiseException('Could not open ownership intent for flush');
  try
    if not FlushFileBuffers(H) then RaiseException('Could not flush ownership intent');
  finally
    CloseHandle(H);
  end;
end;

procedure WriteIntent(Id, Identity: string);
var Rows: TStringList; Tmp, Final: string;
begin
  if not ValidId(Id) then RaiseException('Invalid slot ID');
  Final := RecordPath(Id, '.intent');
  if Identity = 'unbound' then Tmp := RecordPath(Id, '.new')
  else Tmp := RecordPath(Id, '.binding');
  RequireSafe(Tmp);
  RequireSafe(Final);
  if FileExists(Tmp) or (FileExists(Final) <> (Identity <> 'unbound')) then
    RaiseException('Ownership intent name collision or binding state mismatch');
  Rows := TStringList.Create;
  try
    OwnedRows(Rows);
    Rows.Insert(0, Identity);
    Rows.Insert(0, Lowercase(GetSHA256OfString(AnsiString(Rows.Text))));
    Rows.Insert(0, 'QryptPath-Owned-Slot-1|' + Id);
    if not SaveStringToFile(Tmp, AnsiString(Rows.Text), False) then
      RaiseException('Could not write ownership intent');
    FlushJournal(Tmp);
    if Identity = 'unbound' then begin
      if not MoveFileExW(Tmp, Final, 8) then RaiseException('Could not publish ownership intent');
    end else if not MoveFileExW(Tmp, Final, 9) then
      RaiseException('Could not publish ownership binding');
  finally
    Rows.Free;
  end;
end;

procedure PromoteIntent(Id: string);
var Intent, Committed: string;
begin
  Intent := RecordPath(Id, '.intent');
  Committed := RecordPath(Id, '.committed');
  RequireSafe(Intent);
  RequireSafe(Committed);
  if not MoveFileExW(Intent, Committed, 8) then
    RaiseException('Could not commit ownership intent; recovery required');
end;

function OwnedDigest(Files: TStringList; Rel: string): string;
var L, R, M, P, C: Integer; Row: string;
begin
  L := 0;
  R := Files.Count - 1;
  Result := '';
  while L <= R do begin
    M := (L + R) div 2;
    Row := Files[M];
    P := Pos('=', Row);
    C := CompareText(Copy(Row, 1, P), Rel + '=');
    if C = 0 then begin
      Result := Copy(Row, P + 1, 64);
      Exit;
    end;
    if C < 0 then L := M + 1
    else R := M - 1;
  end;
end;

procedure ReadRecord(Path, Id: string; Files, Dirs: TStringList; var Identity: string);
var Rows: TStringList; Size: Int64; I: Integer; Rel, Parent, Hash: string;
begin
  RequireSafe(Path);
  if not FileSize64(Path, Size) or (Size < 64) or (Size > 3000000) then
    RaiseException('Ownership record absent or out of bounds');
  Rows := TStringList.Create;
  try
    Rows.LoadFromFile(Path);
    if (Rows.Count < 4) or (Rows.Count > 8004) then RaiseException('Invalid ownership row count');
    if Rows[0] <> ('QryptPath-Owned-Slot-1|' + Id) then RaiseException('Ownership identity mismatch');
    Rows.Delete(0);
    Hash := Rows[0];
    Rows.Delete(0);
    if not ValidDigest(Hash) or (Hash <> Lowercase(GetSHA256OfString(AnsiString(Rows.Text)))) then
      RaiseException('Ownership checksum mismatch');
    Identity := Rows[0];
    Rows.Delete(0);
    if Identity <> 'unbound' then begin
      if Length(Identity) <> 24 then RaiseException('Invalid volume/file identity');
      for I := 1 to 24 do
        if Pos(Identity[I], '0123456789ABCDEF') = 0 then RaiseException('Invalid volume/file identity');
    end;
    for I := 0 to Rows.Count - 1 do begin
      if (Length(Rows[I]) < 66) or (Copy(Rows[I], 65, 1) <> '|') then RaiseException('Invalid ownership row');
      Rel := Copy(Rows[I], 66, 220);
      if (Length(Rel) <> Length(Rows[I]) - 65) or not ValidRelative(Rel) then RaiseException('Invalid relative path');
      Hash := Copy(Rows[I], 1, 64);
      if not ValidDigest(Hash) then RaiseException('Invalid ownership digest');
      if OwnedDigest(Files, Rel) <> '' then RaiseException('Duplicate owned path');
      Files.Add(Rel + '=' + Hash);
      Parent := ExtractFileDir(Rel);
      while Parent <> '' do begin
        if Dirs.IndexOf(Parent) < 0 then Dirs.Add(Parent);
        Parent := ExtractFileDir(Parent);
      end;
    end;
  finally
    Rows.Free;
  end;
end;

procedure WalkOwned(Base, Rel: string; Files, Dirs: TStringList; Remove: Boolean);
var Rec: TFindRec; Dir, Child, Path, Hash: string;
begin
  Dir := Base;
  if Rel <> '' then Dir := Base + '\' + Rel;
  RequireSafe(Dir);
  if FileExists(Dir) then RaiseException('Owned slot is not a directory');
  if not DirExists(Dir) then Exit;
  if FindFirst(Dir + '\*', Rec) then begin
    try
      repeat
        if (Rec.Name <> '.') and (Rec.Name <> '..') then begin
          Child := Rec.Name;
          if Rel <> '' then Child := Rel + '\' + Child;
          Path := Base + '\' + Child;
          if not ValidRelative(Child) or ((Rec.Attributes and ReparseFlag) <> 0) then
            RaiseException('Unsafe item in owned slot');
          if (Rec.Attributes and FILE_ATTRIBUTE_DIRECTORY) <> 0 then begin
            if Dirs.IndexOf(Child) < 0 then RaiseException('Foreign directory in owned slot');
            WalkOwned(Base, Child, Files, Dirs, Remove);
          end else begin
            Hash := OwnedDigest(Files, Child);
            if (Hash = '') or (CompareText(GetSHA256OfFile(Path), Hash) <> 0) then
              RaiseException('Unknown or changed file in owned slot; not deleting');
            if Remove and not DeleteFile(Path) then RaiseException('Owned file busy; retry after closing Desktop');
          end;
        end;
      until not FindNext(Rec);
    finally
      FindClose(Rec);
    end;
  end;
  if Remove and not RemoveDir(Dir) then RaiseException('Owned directory remains; recovery required');
end;

function ShortcutTarget(Link: string): string;
var Wsh, Shortcut: Variant;
begin
  RequireSafe(Link);
  Result := '';
  if DirExists(Link) then RaiseException('Shortcut path is a directory');
  if not FileExists(Link) then Exit;
  Wsh := CreateOleObject('WScript.Shell');
  Shortcut := Wsh.CreateShortcut(Link);
  Result := Shortcut.TargetPath;
  if Result = '' then RaiseException('Shortcut readback unavailable; no changes made');
end;

function ActiveId: string;
var Target: string;
begin
  Result := '';
  Target := ShortcutTarget(ActiveLink);
  if Target = '' then Exit;
  Result := ExtractFileName(ExtractFileDir(ExtractFileDir(Target)));
  if not ValidId(Result) or
     (CompareText(Target, VersionsRoot + '\' + Result + '\runtime\pythonw.exe') <> 0) then
    RaiseException('Active shortcut targets an unknown slot');
end;

procedure ReconcileRecord(Path, Active: string; Uninstalling, Apply: Boolean);
var Id, Extension, Base, TempLink, Target, Identity: string; Files, Dirs: TStringList; Erase: Boolean; I: Integer;
begin
  Extension := ExtractFileExt(Path);
  Id := Copy(ExtractFileName(Path), 1, Length(ExtractFileName(Path)) - Length(Extension));
  if not ValidId(Id) or ((Extension <> '.new') and (Extension <> '.intent') and (Extension <> '.committed')) then
    RaiseException('Unknown ownership journal entry');
  Base := VersionsRoot + '\' + Id;
  TempLink := TemporaryLink(Id);
  Files := TStringList.Create;
  Dirs := TStringList.Create;
  try
    Dirs.Sorted := True;
    Files.Sorted := True;
    ReadRecord(Path, Id, Files, Dirs, Identity);
    RequireSafe(Base);
    if FileExists(Base) then RaiseException('Owned slot is not a directory');
    if DirExists(Base) then begin
      if Identity = 'unbound' then RaiseException('Existing slot has no durable NTFS binding');
      if DirectoryIdentity(Base) <> Identity then RaiseException('Slot NTFS identity changed; preserving it');
    end else if Id = Active then RaiseException('Active slot directory is missing');
    if (Extension = '.new') and (DirExists(Base) or FileExists(Base) or (Id = Active)) then
      RaiseException('Unpublished ownership record has ambiguous slot');
    if (Extension = '.committed') and not Uninstalling then Exit;
    Erase := Uninstalling or (Id <> Active);
    Target := ShortcutTarget(TempLink);
    if (Target <> '') and (CompareText(Target, Base + '\runtime\pythonw.exe') <> 0) then
      RaiseException('Foreign staging shortcut; not deleting');
    if Erase then WalkOwned(Base, '', Files, Dirs, Apply)
    else if Extension = '.intent' then begin
      WalkOwned(Base, '', Files, Dirs, False);
      for I := 0 to Files.Count - 1 do
        if not FileExists(Base + '\' + Copy(Files[I], 1, Pos('=', Files[I]) - 1)) then
          RaiseException('Published slot is incomplete');
    end;
    if not Apply then Exit;
    if (Target <> '') and not DeleteFile(TempLink) then RaiseException('Owned staging shortcut remains');
    if Erase then begin
      if not DeleteFile(Path) then RaiseException('Owned journal could not be removed');
      Log('Removed journaled slot ' + Id);
    end else if Extension = '.intent' then begin
      if not FileExists(Base + '\runtime\pythonw.exe') then RaiseException('Published slot incomplete; recovery stopped');
      PromoteIntent(Id);
      Log('Reconciled already published slot ' + Id);
    end;
  finally
    Dirs.Free;
    Files.Free;
  end;
end;

procedure RecoverOwned(Uninstalling, Apply: Boolean);
var Active, Name, Id: string; Paths, Seen: TStringList; Rec: TFindRec; I: Integer;
begin
  RequireSafe(VersionsRoot);
  RequireSafe(JournalRoot);
  Active := ActiveId;
  Paths := TStringList.Create;
  Seen := TStringList.Create;
  try
    if FindFirst(JournalRoot + '\*', Rec) then begin
      try
        repeat
          Name := Rec.Name;
          if (Name <> '.') and (Name <> '..') then begin
            if (Rec.Attributes and (ReparseFlag or FILE_ATTRIBUTE_DIRECTORY)) <> 0 then
              RaiseException('Unsafe ownership entry');
            if Paths.Count >= 512 then RaiseException('Ownership journal full; review required');
            Id := Copy(Name, 1, Length(Name) - Length(ExtractFileExt(Name)));
            if Seen.IndexOf(Id) >= 0 then RaiseException('Ambiguous ownership state');
            Seen.Add(Id);
            Paths.Add(JournalRoot + '\' + Name);
          end;
        until not FindNext(Rec);
      finally
        FindClose(Rec);
      end;
    end;
    if (Active <> '') and (Seen.IndexOf(Active) < 0) then RaiseException('Active slot has no ownership record');
    for I := 0 to Paths.Count - 1 do ReconcileRecord(Paths[I], Active, Uninstalling, False);
    if not Apply then Exit;
    if Uninstalling and (Active <> '') and not DeleteFile(ActiveLink) then
      RaiseException('Could not retire active shortcut; payload unchanged');
    for I := 0 to Paths.Count - 1 do ReconcileRecord(Paths[I], Active, Uninstalling, True);
    if Uninstalling then begin
      { Never recurse into or delete an unjournaled directory. }
      RemoveDir(JournalRoot);
      RemoveDir(VersionsRoot);
    end;
  finally
    Seen.Free;
    Paths.Free;
  end;
end;
