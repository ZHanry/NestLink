; 仅个人离线构建包含此文件。先释放检测器，已有可用解码器时不释放扩展。
[Files]
Source: "{#HevcProbe}"; DestName: "hevc_probe.exe"; Flags: dontcopy
Source: "{#HevcBundle}"; DestName: "HEVC.appxbundle"; Flags: dontcopy nocompression

[CustomMessages]
chinesesimp.HevcTitle=远程画面解码
english.HevcTitle=Remote desktop video
chinesesimp.HevcSubtitle=当前 Windows 账号未能解码 H.265 测试画面
english.HevcSubtitle=The current Windows user could not decode the H.265 test frame
chinesesimp.HevcBody=查看远程画面需要 H.265 解码器。安装程序内含微软 HEVC 视频扩展 2.4.171.0（设备厂商版），仅限你有使用授权的电脑。安装后将自动复测。%n%n取消勾选仍可安装 NestLink，使用组网和内网穿透。
english.HevcBody=Viewing remote desktops requires H.265 decoding. This offline installer includes Microsoft HEVC Video Extensions from Device Manufacturer 2.4.171.0 for licensed devices only. Setup will retest decoding after installation.%n%nUncheck to keep installing NestLink without the extension.
chinesesimp.HevcOption=为当前 Windows 账号安装 HEVC 视频扩展
english.HevcOption=Install the HEVC extension for the current Windows user
chinesesimp.HevcProgress=正在安装 HEVC 视频扩展并复测…
english.HevcProgress=Installing the HEVC extension and checking video playback…
chinesesimp.HevcPresent=H.265 解码测试通过，已跳过扩展安装。
english.HevcPresent=H.265 playback works. The extension was skipped.
chinesesimp.HevcInstalled=已补装 HEVC 视频扩展，H.265 解码复测通过。
english.HevcInstalled=HEVC installed. The H.265 playback test passed.
chinesesimp.HevcSkipped=已跳过 HEVC 扩展。查看远程画面前请先配置 H.265 解码器。
english.HevcSkipped=Extension skipped. Set up H.265 decoding before viewing remote desktops.
chinesesimp.HevcFailed=H.265 解码仍不可用。请检查 HEVC 扩展和显卡驱动。组网与穿透不受影响。
english.HevcFailed=H.265 playback failed. Check the HEVC extension and GPU driver. Networks and tunnels still work.
chinesesimp.HevcUnknown=未能检测 H.265 解码能力，未改动系统扩展。请用日常账号双击运行安装包。
english.HevcUnknown=Unable to test H.265. The extension was left unchanged. Start Setup from your normal account.

[Code]
var
  HevcPage: TInputOptionWizardPage;
  HevcState: Integer;
  HevcOutcome: String;

function RunHevc(const Args: String): Integer;
var
  Code: Integer;
begin
  Result := -1;
  try
    if ExecAsOriginalUser(ExpandConstant('{tmp}\hevc_probe.exe'), Args,
        ExpandConstant('{tmp}'), SW_HIDE, ewWaitUntilTerminated, Code) then
      Result := Code;
    Log('HEVC ' + Args + ' result=' + IntToStr(Code));
  except
    Log('HEVC: ' + GetExceptionMessage);
  end;
end;

procedure InitializeWizard;
begin
  HevcState := -1;
  HevcOutcome := 'HevcUnknown';
  try
    ExtractTemporaryFile('hevc_probe.exe');
    HevcState := RunHevc('');
  except
    Log('HEVC: ' + GetExceptionMessage);
  end;
  if HevcState = 0 then
    HevcOutcome := 'HevcPresent';
  HevcPage := CreateInputOptionPage(wpSelectTasks, CustomMessage('HevcTitle'),
    CustomMessage('HevcSubtitle'), CustomMessage('HevcBody'), False, False);
  HevcPage.Add(CustomMessage('HevcOption'));
  HevcPage.Values[0] := True;
end;

function ShouldSkipPage(PageID: Integer): Boolean;
begin
  Result := (PageID = HevcPage.ID) and (HevcState <> 1);
end;

procedure CompleteHevc;
begin
  if HevcState <> 1 then
    Exit;
  HevcOutcome := 'HevcSkipped';
  if not HevcPage.Values[0] then
    Exit;
  HevcOutcome := 'HevcFailed';
  try
    WizardForm.StatusLabel.Caption := CustomMessage('HevcProgress');
    ExtractTemporaryFile('HEVC.appxbundle');
    if CompareText(GetSHA256OfFile(ExpandConstant('{tmp}\HEVC.appxbundle')), '{#HevcHash}') <> 0 then
      Log('HEVC: bundle verification failed')
    else begin
      RunHevc('--install');
      { 新进程重新枚举，以实测画面决定结果。 }
      if RunHevc('') = 0 then
        HevcOutcome := 'HevcInstalled';
    end;
  except
    Log('HEVC: ' + GetExceptionMessage);
  end;
  Log('HEVC: ' + HevcOutcome);
end;

procedure CurPageChanged(CurPageID: Integer);
begin
  if CurPageID = wpFinished then
    WizardForm.FinishedLabel.Caption := CustomMessage(HevcOutcome);
end;
