using System;
using System.Collections.Generic;
using System.Linq;

namespace CertExamStudio_V2._0;

// The terminal owns a stack of EXEC contexts. Authentication never becomes a CLI
// command, and returning from a remote hop restores the originating engine/mode.
internal sealed class TopologyTerminalContext : IDisposable
{
    private readonly NetworkTopologyData? _topology;
    private readonly TopologyDevice _root;
    private readonly Action? _changed;
    private readonly Stack<(TopologyCliEngine Engine, TopologyRemoteSession? Remote)> _parents = new();
    private sealed record Login(TopologyDevice Source, string Address, string Protocol, string Username, bool NeedUsername,int Port=0);
    private Login? _login;
    private bool _consoleLogin;
    private string? _consoleList;
    internal TopologyCliEngine Engine { get; private set; }
    internal TopologyRemoteSession? Remote { get; private set; }
    internal bool LoggingIn => _login != null;
    internal bool AwaitingPassword => _login is { NeedUsername: false };
    internal bool CanReturn => _parents.Count > 0;
    internal string DeviceId => Remote?.Target.Id ?? _root.Id;
    internal string LoginPrompt => _login?.NeedUsername == true ? "Username: " : "Password: ";

    internal TopologyTerminalContext(TopologyDevice root, NetworkTopologyData? topology,
        Action? changed = null, TopologyRemoteSession? remote = null)
    {
        _root = root; _topology = topology; _changed = changed;
        Engine = CreateEngine(root, remote); Remote = remote;
        if (remote == null && TopologyDevicePower.Ready(root)) BeginConsoleLogin();
    }
    internal void BeginConsoleLogin()
    {
        if (Remote != null || !TopologyRemoteAccess.Managed(_root)) return;
        var line = _root.Cli.Lines.GetValueOrDefault("console 0") ?? new TopologyLineSettings();
        _consoleList = TopologyAaa.ListName(_root, line);
        _consoleLogin = _consoleList != null || line.LoginLocal || line.LoginRequired;
        if (!_consoleLogin) return;
        Engine.SetInitialPrivilege(1);
        _login = new Login(_root, "", "console", "", _consoleList != null || line.LoginLocal);
    }
    private TopologyCliEngine CreateEngine(TopologyDevice device, TopologyRemoteSession? remote)
    {
        var engine = new TopologyCliEngine(device, _topology);
        if (remote != null) { engine.RemoteSession = true; engine.SetInitialPrivilege(remote.Privilege); }
        if (_changed != null) engine.ConfigurationChanged += _changed;
        return engine;
    }
    internal bool TryStart(string command, bool allowed, out string response)
    {
        response = "";
        var words = command.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        if (!allowed || _topology == null || words.Length == 0) return false;
        string protocol = words[0].ToLowerInvariant();
        if (protocol is not ("ssh" or "telnet")) return false;
        bool ssh = protocol == "ssh";
        string username = "";
        string address;
        if (ssh)
        {
            if (!TopologyHostShell.TrySshCommand(command, out username, out address))
            {
                response = "% Usage: ssh -l <username> <destination> or ssh <username>@<destination>";
                return true;
            }
        }
        else
        {
            if (words.Length is not (2 or 3))
            {
                response = "% Usage: telnet <destination> [port]";
                return true;
            }
            address = words[1];
        }
        if (_parents.Count >= 16) { response = "% Maximum nested remote sessions reached."; return true; }
        var source = Remote?.Target ?? _root;
        int port=0;if(!ssh&&words.Length==3&&(!int.TryParse(words[2],out port)||port<1||port>65535)){response="% Usage: telnet <destination> [port 1..65535].";return true;}
        if (!TopologyRemoteAccess.TryPrepare(_topology, source, address, protocol, out var line, out string error,port))
        { response = "% " + error; return true; }
        _login = new Login(source, address, protocol, username, !ssh && line!.LoginLocal,port);
        response = "Connecting to " + address + " ...";
        if (!ssh && !line!.LoginLocal && !line.LoginRequired) response += "\n" + SubmitLogin("");
        return true;
    }
    internal string SubmitLogin(string input)
    {
        var login = _login;
        if (login == null) return "";
        if (login.NeedUsername) { _login = login with { Username = input, NeedUsername = false }; return ""; }
        _login = null;
        if (_consoleLogin)
        {
            var line = _root.Cli.Lines.GetValueOrDefault("console 0") ?? new TopologyLineSettings();
            int privilege = 1;
            bool accepted = _consoleList != null
                ? TopologyAaa.Authenticate(_topology, _root, _consoleList, login.Username, input, out privilege, out _)
                : line.LoginLocal
                    ? TopologyAaa.Local(_root, login.Username, input, out privilege)
                    : TopologyCredential.Verify(input, line.PasswordSecret);
            if (!accepted)
            {
                BeginConsoleLogin();
                return "% Authentication failed.";
            }
            _consoleLogin = false;
            Engine.SetInitialPrivilege(privilege);
            return "";
        }
        TopologyRemoteSession? opened = null;
        try
        {
            if (!TopologyRemoteAccess.TryOpen(_topology!, login.Source, login.Address, login.Protocol,
                login.Username, input, out opened, out string error, countTraffic: false,destinationPort:login.Port)) return "% " + error;
            var engine = CreateEngine(opened!.Target, opened);
            _parents.Push((Engine, Remote));
            Engine = engine; Remote = opened;
            return "Connected to " + opened.Target.DisplayHostname + ".\n" + Engine.MotdBanner;
        }
        catch { opened?.Dispose(); throw; }
    }
    internal void CancelLogin() { _login = null; if (_consoleLogin) BeginConsoleLogin(); }
    internal bool Return()
    {
        CancelLogin();
        if (_parents.Count == 0) return false;
        Remote?.Dispose();
        var parent = _parents.Pop(); Engine = parent.Engine; Remote = parent.Remote;
        return true;
    }
    public void Dispose()
    {
        CancelLogin(); Remote?.Dispose();
        while (_parents.TryPop(out var parent)) parent.Remote?.Dispose();
    }
}
