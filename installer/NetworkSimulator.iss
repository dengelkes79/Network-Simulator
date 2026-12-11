#define AppName "Network Simulator"
[Setup]
AppId={{D15059E2-E06F-45AD-BEC4-916EBB95ECB1}
AppName={#AppName}
AppVersion={#AppVersion}
AppPublisher=Network Simulator
AppPublisherURL=https://github.com/dengelkes79/Network-Simulator
DefaultDirName={localappdata}\Programs\{#AppName}
DefaultGroupName={#AppName}
DisableProgramGroupPage=yes
UninstallDisplayIcon={app}\Network Simulator.exe
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
PrivilegesRequired=lowest
MinVersion=10.0.22000
OutputDir={#PackageOutput}
OutputBaseFilename=Network-Simulator-v{#AppVersion}-win-x64-setup
Compression=lzma2
SolidCompression=yes
WizardStyle=modern
SetupLogging=yes

[Tasks]
Name: "desktopicon"; Description: "Create a desktop shortcut"; Flags: unchecked
Name: "sharedruntime"; Description: "Download and install the shared .NET 10 Desktop Runtime (x64)"; Check: NeedsSharedRuntime

Name: "npcaphelp"; Description: "Open the Npcap download page for optional physical Ethernet support"; Flags: unchecked; Check: NeedsNpcap

[Files]
Source: "{#Payload}\*"; DestDir: "{app}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{group}\Network Simulator"; Filename: "{app}\Network Simulator.exe"; WorkingDir: "{app}"
Name: "{autodesktop}\Network Simulator"; Filename: "{app}\Network Simulator.exe"; WorkingDir: "{app}"; Tasks: desktopicon

[Run]
Filename: "{app}\Network Simulator.exe"; WorkingDir: "{app}"; Description: "Launch Network Simulator"; Flags: postinstall nowait skipifsilent runasoriginaluser unchecked

Filename: "https://npcap.com/#download"; Description: "Open the Npcap download page"; Tasks: npcaphelp; Flags: shellexec postinstall nowait skipifsilent runasoriginaluser

[Code]
const
  DotNetRegistryKey = 'SOFTWARE\dotnet\Setup\InstalledVersions\x64';
  RuntimeUrl = 'https://builds.dotnet.microsoft.com/dotnet/WindowsDesktop/10.0.15/windowsdesktop-runtime-10.0.15-win-x64.exe';
  RuntimeHash = 'e61b030c1673edfa3c0844502eff83198c46af9e7df70dfc6e2efc5b11ea513a';
  RuntimeFile = 'windowsdesktop-runtime-win-x64.exe';

function NeedsNpcap: Boolean;
begin
  Result := not FileExists(ExpandConstant('{sys}\Npcap\wpcap.dll')) or
    not RegKeyExists(HKLM64, 'SYSTEM\CurrentControlSet\Services\npcap');
end;

function HasDesktopRuntimeAt(Root: String): Boolean;
var
  DesktopPath: String;
  Entry: TFindRec;
begin
  Result := False;
  if Root = '' then
    Exit;
  DesktopPath := AddBackslash(Root) + 'shared\Microsoft.WindowsDesktop.App\';
  if not FindFirst(DesktopPath + '10.0.*', Entry) then
    Exit;
  try
    repeat
      if ((Entry.Attributes and FILE_ATTRIBUTE_DIRECTORY) <> 0) and
         (Pos('-', Entry.Name) = 0) and
         FileExists(DesktopPath + Entry.Name + '\PresentationFramework.dll') then
      begin
        Result := True;
        Exit;
      end;
    until not FindNext(Entry);
  finally
    FindClose(Entry);
  end;
end;

function NeedsSharedRuntime: Boolean;
var
  RegisteredPath: String;
begin
  Result := not HasDesktopRuntimeAt(ExpandConstant('{commonpf64}\dotnet'));
  if Result and RegQueryStringValue(HKLM64, DotNetRegistryKey, 'InstallLocation', RegisteredPath) then
    Result := not HasDesktopRuntimeAt(RegisteredPath);
end;

function PrepareToInstall(var NeedsRestart: Boolean): String;
var
  DownloadPage: TDownloadWizardPage;
  ExitCode: Integer;
  Failure: String;
begin
  Result := '';
  if not NeedsSharedRuntime then
  begin
    Log('Shared .NET 10 Desktop Runtime (x64) is already installed.');
    Exit;
  end;
  if not WizardIsTaskSelected('sharedruntime') then
  begin
    Log('Shared runtime installation was skipped. Network Simulator uses its bundled runtime.');
    Exit;
  end;

  DownloadPage := CreateDownloadPage('Installing .NET 10 Desktop Runtime',
    'Downloading the shared x64 runtime from Microsoft.', nil);
  DownloadPage.Clear;
  DownloadPage.Add(RuntimeUrl, RuntimeFile, RuntimeHash);
  try
    DownloadPage.Show;
    try
      DownloadPage.Download;
    finally
      DownloadPage.Hide;
    end;
    if not ShellExec('runas', ExpandConstant('{tmp}\') + RuntimeFile, '/install /quiet /norestart',
      ExpandConstant('{tmp}'), SW_HIDE, ewWaitUntilTerminated, ExitCode) then
      RaiseException('Could not start the Microsoft runtime installer.');
    if (ExitCode = 1641) or (ExitCode = 3010) then
      NeedsRestart := True
    else if (ExitCode <> 0) and NeedsSharedRuntime then
      RaiseException(Format('Microsoft runtime setup exited with code %d.', [ExitCode]));
    Log(Format('Shared runtime setup returned %d.', [ExitCode]));
  except
    Failure := GetExceptionMessage;
    Log('Optional shared runtime installation failed: ' + Failure);
    if not WizardSilent then
      MsgBox('The shared runtime could not be installed. Network Simulator will continue installing with its bundled runtime.' + #13#10#13#10 + Failure, mbInformation, MB_OK);
  end;
end;
