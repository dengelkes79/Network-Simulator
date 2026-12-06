using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Cryptography;
using System.Text.Json;

namespace CertExamStudio_V2._0;

public sealed class TopologyLocalUser
{
    public string Secret { get; set; } = "";
    public int Privilege { get; set; } = 1;
}
public sealed class TopologyManagementSettings
{
    public bool AaaEnabled { get; set; }
    public Dictionary<string, string[]> AaaLoginLists { get; set; } = new(StringComparer.Ordinal);
    public List<TopologyAaaClientServer> AaaServers { get; set; } = new();
    public string AaaExecAuthorization { get; set; } = "";
    public string AaaExecAccounting { get; set; } = "";
    public string DomainName { get; set; } = "";
    private int _rsaKeyBits;
    public int RsaKeyBits { get=>_rsaKeyBits; set{if(value==0||value!=_rsaKeyBits)WireSshHostKey="";_rsaKeyBits=value;} }
    public string WireSshHostKey { get; set; } = "";
    public int SshVersion { get; set; } = 2;
    public Dictionary<int, TopologyLineSettings> VtyLines { get; set; } = new();
    public string EnableSecret { get; set; } = "";
    public Dictionary<string, TopologyLocalUser> Users { get; set; } = new(StringComparer.Ordinal);
    public TopologyManagementSettings Clone() => JsonSerializer.Deserialize<TopologyManagementSettings>(JsonSerializer.Serialize(this))!;
}
// Simulator credential storage, not an IOS password encoding or an SSH cryptographic implementation.
internal static class TopologyCredential
{
    private const string Prefix = "CES-PBKDF2$";
    internal static string Encode(string value)
    {
        if (ValidEncoding(value)) return value;
        byte[] salt = RandomNumberGenerator.GetBytes(16);
        byte[] hash = Rfc2898DeriveBytes.Pbkdf2(value, salt, 10000, HashAlgorithmName.SHA256, 32);
        return Prefix + Convert.ToBase64String(salt) + "$" + Convert.ToBase64String(hash);
    }
    private static bool ValidEncoding(string value)
    {
        if (!value.StartsWith(Prefix, StringComparison.Ordinal)) return false;
        try { var parts = value[Prefix.Length..].Split('$'); return parts.Length == 2 &&
            Convert.FromBase64String(parts[0]).Length == 16 && Convert.FromBase64String(parts[1]).Length == 32; }
        catch (FormatException) { return false; }
    }
    internal static bool Verify(string supplied, string encoded)
    {
        if (!ValidEncoding(encoded)) return false;
        var parts = encoded[Prefix.Length..].Split('$');
        var hash = Rfc2898DeriveBytes.Pbkdf2(supplied, Convert.FromBase64String(parts[0]), 10000, HashAlgorithmName.SHA256, 32);
        return CryptographicOperations.FixedTimeEquals(hash, Convert.FromBase64String(parts[1]));
    }
}

public sealed partial class TopologyCliEngine
{
    internal string Hostname => _state.Hostname;
    public bool AwaitingPassword { get; private set; }
    internal void CancelPassword() => AwaitingPassword = false;
    internal bool RemoteSession { get; set; }
    internal bool RemoteExitRequested { get; private set; }
    internal void SetInitialPrivilege(int privilege) => _mode = privilege == 15 ? 1 : 0;
    private string EnableCommand()
    {
        if (!string.IsNullOrEmpty(_state.Management.EnableSecret))
        { AwaitingPassword = true; return ""; }
        if (RemoteSession) return "% No enable secret configured.";
        _mode = 1; return "";
    }
    private IEnumerable<string[]> ManagementGrammar(int mode) => mode == 2 ? new[] {
        new[]{"username","<name>","secret","<password>"}, new[]{"username","<name>","password","<password>"},
        new[]{"username","<name>","privilege","<level>","secret","<password>"},
        new[]{"username","<name>","privilege","<level>","password","<password>"}, new[]{"no","username","<name>"},
        new[]{"enable","secret","<password>"}, new[]{"no","enable","secret"},
        new[]{"ip","domain-name","<name>"}, new[]{"ip","domain","name","<name>"},
        new[]{"no","ip","domain-name"},new[]{"no","ip","domain","name"},
        new[]{"crypto","key","generate","rsa"},new[]{"crypto","key","generate","rsa","modulus","<bits>"},
        new[]{"crypto","key","generate","rsa","general-keys","modulus","<bits>"},
        new[]{"crypto","key","zeroize","rsa"}, new[]{"ip","ssh","version","<version>"}
    }.Concat(AaaGrammar(2)) : mode == 8 ? new[] { new[]{"password","<password>"},new[]{"no","password"},
        new[]{"transport","input","<protocol>","<protocol>"} }.Concat(AaaGrammar(8)) : Array.Empty<string[]>();

    private bool ExecuteManagement(string[] tokens, string command, out string response)
    {
        response = "";
        if (tokens.Length == 0) return false;
        if (ExecuteAaa(tokens, out response)) return true;
        if ((_mode == 0 || _mode == 1) && RemoteSession && (command == "exit" || command == "logout"))
        { RemoteExitRequested = true; response = "Connection closed."; return true; }
        if ((_mode == 0 || _mode == 1) && (tokens[0] == "ssh" || tokens[0] == "telnet"))
        { response = "% Use the interactive SSH/Telnet client in a device console or desktop."; return true; }
        if (command == "show ip ssh")
        { response = _state.Management.RsaKeyBits == 0 ? "SSH disabled: no simulated RSA key pair." :
            $"SSH version {_state.Management.SshVersion} enabled (simulated); RSA {_state.Management.RsaKeyBits} bits."; return true; }
        if (command == "show users" || command == "show ssh")
        { response = _topology == null ? "No remote sessions." : TopologyRemoteAccess.ShowSessions(_topology, _device, command == "show ssh"); return true; }
        if (_mode == 2)
        {
            var settings = _state.Management;
            if (tokens[0] == "username")
            {
                int privilege = 1;
                if (tokens.Length == 6 && (!int.TryParse(tokens[3], out privilege) || privilege is not (1 or 15)))
                { response = "% This simulator supports privilege 1 or 15."; return true; }
                settings.Users[tokens[1]] = new() { Secret = TopologyCredential.Encode(tokens[^1]), Privilege = privilege };
            }
            else if (tokens.Length == 3 && tokens[0] == "no" && tokens[1] == "username") settings.Users.Remove(tokens[2]);
            else if (tokens.Length == 3 && tokens[0] == "enable" && tokens[1] == "secret") settings.EnableSecret = TopologyCredential.Encode(tokens[2]);
            else if (command == "no enable secret") settings.EnableSecret = "";
            else if (tokens[0] == "ip" && (tokens[1] == "domain-name" || tokens.Length == 4 && tokens[1] == "domain" && tokens[2] == "name"))
            { if (tokens[^1].Length > 253) { response = "% Domain name is too long."; return true; } settings.DomainName = tokens[^1]; }
            else if (command == "no ip domain-name" || command == "no ip domain name") settings.DomainName = "";
            else if (command.StartsWith("crypto key generate rsa", StringComparison.Ordinal))
            {
                int bits = 2048;
                if (tokens.Length > 4 && (!int.TryParse(tokens[^1], out bits) || bits < 768 || bits > 4096))
                { response = "% Specify a simulated RSA modulus from 768 to 4096 bits."; return true; }
                if (string.IsNullOrWhiteSpace(settings.DomainName) || string.IsNullOrWhiteSpace(_state.Hostname) ||
                    _state.Hostname == "Router" || _state.Hostname == "Switch")
                { response = "% Configure a hostname and IP domain name first."; return true; }
                settings.RsaKeyBits = bits; response = $"RSA key pair generated ({bits} bits, simulated).";
            }
            else if (command == "crypto key zeroize rsa") settings.RsaKeyBits = 0;
            else if (tokens.Length == 4 && tokens[0] == "ip" && tokens[1] == "ssh" && tokens[2] == "version")
            { if (tokens[3] != "2") { response = "% Only simulated SSH version 2 is supported."; return true; } settings.SshVersion = 2; }
            else return false;
        }
        else if (_mode == 8 && _state.Lines.TryGetValue(_selectedLine, out var line))
        {
            Action<TopologyLineSettings>? edit = null;
            if (tokens is ["login", "authentication", var list])
            {
                if (!_state.Management.AaaEnabled || !_state.Management.AaaLoginLists.ContainsKey(list))
                { response = "% Configure the AAA login method list first."; return true; }
                edit = x => { x.AaaLogin = list; x.LoginLocal = false; x.LoginRequired = false; };
            }
            else if (command == "no login authentication") edit = x => x.AaaLogin = "";
            else if (tokens[0] == "password") { string secret = TopologyCredential.Encode(tokens[1]); edit = x => x.PasswordSecret = secret; }
            else if (command == "no password") edit = x => x.PasswordSecret = "";
            else if (command == "login local" || command == "no login local") edit = x => { x.AaaLogin = ""; x.LoginLocal = command == "login local"; if (x.LoginLocal) x.LoginRequired = false; };
            else if (command == "login" || command == "no login") edit = x => { x.AaaLogin = ""; x.LoginRequired = command == "login"; if (x.LoginRequired) x.LoginLocal = false; };
            else if (command == "logging synchronous" || command == "no logging synchronous") edit = x => x.LoggingSynchronous = command == "logging synchronous";
            else if (command == "no exec-timeout") edit = x => { x.ExecTimeoutMinutes = 10; x.ExecTimeoutSeconds = 0; };
            else if (tokens[0] == "exec-timeout")
            {
                if (!int.TryParse(tokens[1], out int minutes) || minutes < 0 || minutes > 35791 ||
                    tokens.Length == 3 && (!int.TryParse(tokens[2], out _) || int.Parse(tokens[2]) < 0 || int.Parse(tokens[2]) > 59))
                { response = "% Invalid exec-timeout."; return true; }
                int seconds = tokens.Length == 3 ? int.Parse(tokens[2]) : 0;
                edit = x => { x.ExecTimeoutMinutes = minutes; x.ExecTimeoutSeconds = seconds; };
            }
            else if (tokens.Length >= 3 && tokens[0] == "transport" && tokens[1] == "input")
            {
                var protocols = tokens.Skip(2).Select(p => p.ToLowerInvariant()).ToArray();
                if (protocols.Any(p => p is not ("ssh" or "telnet" or "all" or "none")) ||
                    protocols.Length > 1 && (protocols.Contains("all") || protocols.Contains("none")))
                { response = "% Use ssh, telnet, ssh telnet, all, or none."; return true; }
                edit = x => x.TransportInput = string.Join(" ", protocols.Distinct());
            }
            else return false;
            if (_selectedLine.StartsWith("vty "))
            {
                var range = _selectedLine.Split(' ');
                var values = new List<(int Slot, TopologyLineSettings Settings)>();
                for (int slot = int.Parse(range[1]); slot <= int.Parse(range[2]); slot++)
                    values.Add((slot, JsonSerializer.Deserialize<TopologyLineSettings>(JsonSerializer.Serialize(TopologyRemoteAccess.Line(_device, slot)))!));
                foreach (var value in values) { edit(value.Settings); _state.Management.VtyLines[value.Slot] = value.Settings; }
            }
            edit(line);
        }
        else return false;
        ConfigurationChanged?.Invoke(); return true;
    }

    private static void AppendManagementConfig(System.Text.StringBuilder output, TopologyManagementSettings settings)
    {
        AppendAaaConfig(output, settings);
        if (settings.DomainName.Length > 0) output.Append("\nip domain-name ").Append(settings.DomainName);
        if (settings.EnableSecret.Length > 0) output.Append("\nenable secret ").Append(settings.EnableSecret);
        foreach (var user in settings.Users.OrderBy(u => u.Key, StringComparer.Ordinal))
            output.Append("\nusername ").Append(user.Key).Append(" privilege ").Append(user.Value.Privilege).Append(" secret ").Append(user.Value.Secret);
        if (settings.RsaKeyBits > 0) output.Append("\ncrypto key generate rsa modulus ").Append(settings.RsaKeyBits);
        if (settings.RsaKeyBits > 0) output.Append("\nip ssh version ").Append(settings.SshVersion);
    }
}

