const
  GenericWrite = $40000000;
  ShareReadWriteDelete = 7;
  OpenExisting = 3;
  ErrorFileNotFound = 2;
  ErrorPathNotFound = 3;
  ErrorSharingViolation = 32;
  ErrorLockViolation = 33;
  RetryCount = 120;

function OpenUpdateTarget(const FileName: String; Access, ShareMode: Cardinal;
  SecurityAttributes: THandle; CreationDisposition, Flags: Cardinal; TemplateFile: THandle): THandle;
  external 'CreateFileW@kernel32.dll stdcall';

function CloseUpdateTarget(Handle: THandle): Boolean;
  external 'CloseHandle@kernel32.dll stdcall';

function ReopenAfterUpdate: Boolean;
var
  Index: Integer;
begin
  Result := False;
  for Index := 1 to ParamCount do
  begin
    if CompareText(ParamStr(Index), '/IAREOPEN') = 0 then
    begin
      Result := True;
      Exit;
    end;
  end;
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  Target: String;
  Handle: THandle;
  Code, Attempt: Integer;
begin
  Result := '';
  if not ReopenAfterUpdate then
    Exit;

  Target := ExpandConstant('{app}\{#MyAppExeName}');
  for Attempt := 0 to RetryCount do
  begin
    { Test write access without truncating or changing the installed executable. }
    Handle := OpenUpdateTarget(Target, GenericWrite, ShareReadWriteDelete, 0, OpenExisting, 0, 0);
    if Handle <> THandle(-1) then
    begin
      CloseUpdateTarget(Handle);
      Log('Update handoff: installed executable is ready to replace.');
      Exit;
    end;

    Code := DLLGetLastError;
    if (Code = ErrorFileNotFound) or (Code = ErrorPathNotFound) then
      Exit;

    if (Code <> ErrorSharingViolation) and (Code <> ErrorLockViolation) then
    begin
      Result := 'Setup could not access ' + Target + '. ' + SysErrorMessage(Code);
      Log('Update handoff: ' + Result);
      Exit;
    end;

    if Attempt = 0 then
      Log('Update handoff: waiting for the installed executable to be released: ' + Target);
    if Attempt < RetryCount then
      Sleep(250);
  end;

  Result := 'Installer Analyzer is still in use. Close all Installer Analyzer windows and run the update again.';
  Log('Update handoff: ' + Result);
end;
