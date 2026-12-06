using System;
using System.Collections.Generic;
using System.Linq;
using System.Numerics;
using System.Text.RegularExpressions;

namespace CertExamStudio_V2._0;

// Shared by the local device GUI and its headless regression. All mutations use the real CLI.
internal static class TopologyDeviceConfigCommands
{
    internal static string[] Import(string text,out string error)
    {
        error="";var commands=new List<string>();
        foreach(string raw in text.Replace("\r","").Split('\n'))
        {
            string line=raw.Trim();
            if(line.Length==0||line.StartsWith('!')||line.StartsWith("Building configuration",StringComparison.OrdinalIgnoreCase)||line.StartsWith("Current configuration",StringComparison.OrdinalIgnoreCase)||line.StartsWith("Using ",StringComparison.OrdinalIgnoreCase)||line.StartsWith("version ",StringComparison.OrdinalIgnoreCase))continue;
            if(line.Equals("end",StringComparison.OrdinalIgnoreCase)||line.Equals("enable",StringComparison.OrdinalIgnoreCase)||line.Equals("configure terminal",StringComparison.OrdinalIgnoreCase)||line.Equals("conf t",StringComparison.OrdinalIgnoreCase))continue;
            if(Regex.IsMatch(line,@"^(reload|write|wr|erase|copy|delete|format|disable|show|do|connect|telnet|ssh|quit)(\s|$)",RegexOptions.IgnoreCase)||line.Contains('\0')||Regex.IsMatch(line,@"^[^\s]+[>#]"))
            {error="Import requires configuration text, without EXEC commands or console prompts: "+line;return Array.Empty<string>();}
            // Multiline banner bodies need terminal input handling rather than config-line parsing.
            if(Regex.IsMatch(line,@"^banner\s",RegexOptions.IgnoreCase))
            {error="Remove banner commands before importing; enter banners through the CLI tab.";return Array.Empty<string>();}
            commands.Add(line);
        }
        if(commands.Count==0)error="No configuration commands found in this file.";
        return commands.ToArray();
    }
    internal static bool ValidHostname(string name)=>name.Length is >=1 and <=63&&name.All(c=>char.IsLetterOrDigit(c)||c is '-' or '_');
    internal static bool KnownPort(TopologyDevice d,string port)=>Regex.IsMatch(port,@"^[A-Za-z][A-Za-z0-9/.:_-]*$")&&
        (d.Interfaces.Contains(port,StringComparer.OrdinalIgnoreCase)||d.Cli.Running.ContainsKey(port));
    internal static bool NexusEthernet(TopologyDevice d,string p)=>d.ComponentModel=="CiscoNexus"&&d.Kind=="Layer3Switch"&&p.StartsWith("Ethernet",StringComparison.OrdinalIgnoreCase);
    internal static bool SupportsAddress(TopologyDevice d,string p)=>KnownPort(d,p)&&
        (NexusEthernet(d,p)?d.Cli.Running.GetValueOrDefault(p)?.RoutedPort==true:
         d.Kind!="Switch"||p.StartsWith("Vlan",StringComparison.OrdinalIgnoreCase)||p.StartsWith("Loopback",StringComparison.OrdinalIgnoreCase));
    internal static string[] Address(TopologyDevice d,string port,string address,string mask,out string error)
    {
        error="";
        if(!KnownPort(d,port)){error="Interface no longer exists.";return Array.Empty<string>();}
        if(!SupportsAddress(d,port)){error="IPv4 addressing requires a routed interface. Select a VLAN interface or enable the Nexus routed-port setting.";return Array.Empty<string>();}
        if(!TopologyStaticRouting.ParseIp(address,out _)||!TopologyStaticRouting.ParseMask(mask,out uint bits)||bits==0)
        {error="Enter a complete IPv4 address and contiguous subnet mask. Use Remove IPv4 to clear an address.";return Array.Empty<string>();}
        string suffix=d.ComponentModel=="CiscoNexus"?address+"/"+BitOperations.PopCount(bits):address+" "+mask;
        return new[]{"interface "+port,"ip address "+suffix};
    }
}

public sealed partial class TopologyCliEngine
{
    internal string ExportLocalConfiguration(bool startup)=>startup&&!HasLocalStartup?"":FormatConfig(startup?_state.Startup:_state.Running);
    internal string LocalConfigurationFileName(bool startup)
    {
        string hostname = startup ? _state.StartupHostname : _state.Hostname;
        if (string.IsNullOrWhiteSpace(hostname)) hostname = _device.Name;
        string safeName = new string(hostname.Where(c=>char.IsLetterOrDigit(c)||c is '-' or '_').ToArray());
        if (safeName.Length == 0) safeName = "Device";
        return safeName + (startup ? "-startup-config.cfg" : "-running-config.cfg");
    }
    private bool HasLocalStartup=>_state.Startup.Count>0||_state.StartupLines.Count>0||_state.StartupVlans.Count>0||_state.StartupSpanningTreePriority.HasValue||_state.StartupSpanningTreeDisabled||_state.StartupSpanningTreeRapid||!string.IsNullOrWhiteSpace(_state.StartupHostname)||_state.StartupStaticRoutes.Count>0||!string.IsNullOrEmpty(_state.StartupDefaultGateway)||_state.StartupSyslog.Hosts.Count>0||_state.StartupHosts.Count>0||_state.StartupDhcp.Pools.Count>0||_state.StartupDhcp.Exclusions.Count>0||!_state.StartupDhcp.Enabled||_state.StartupIpRouting||_state.StartupIpv6UnicastRouting||_state.StartupRipEnabled||_state.StartupOspfEnabled||_state.StartupEigrpEnabled||_state.StartupBgpEnabled||(_state.StartupRoutingFeatures.Isis.Enabled||_state.StartupRoutingFeatures.Multicast.Configured||_state.StartupRoutingFeatures.Discovery.Configured||_state.StartupRoutingFeatures.HasIosSwitchSettings)||_state.StartupRoutingFeatures.OspfVrfProcesses.Count>0||_state.StartupRoutingFeatures.EigrpVrfAddressFamilies.Count>0||_state.StartupRoutingFeatures.NxosFeatures.Count>0;

    internal string[] PrepareLocalConfigImport(string text, out string error)
    {
        if (!TryPrepareSwitchConfigPaste(text, out string batch))
            return TopologyDeviceConfigCommands.Import(text, out error);

        // Keep the generated mode transitions after validating the configuration commands.
        TopologyDeviceConfigCommands.Import(batch, out error);
        return error.Length == 0 ? batch.Split('\n') : Array.Empty<string>();
    }

    internal bool LoadLocalStartup(string text,out string transcript)
    {
        if(LocalConfigBlockReason.Length>0){transcript="% "+LocalConfigBlockReason;return false;}
        var commands=PrepareLocalConfigImport(text,out string error);
        if(error.Length>0){transcript="% "+error;return false;}
        // Validate a replacement off-line, then commit only startup properties. Running state stays live.
        var staged=System.Text.Json.JsonSerializer.Deserialize<TopologyDevice>(System.Text.Json.JsonSerializer.Serialize(_device))!;
        staged.Cli=new();staged.PoweredOn=true;
        var engine=new TopologyCliEngine(staged);
        if(!engine.ExecuteLocalConfigAction(commands,true,out transcript))return false;
        if(!engine.ExecuteLocalConfigAction(new[]{"copy running-config startup-config"},false,out string saved)){transcript+="\n"+saved;return false;}
        foreach(var property in typeof(TopologyCliState).GetProperties().Where(p=>p.Name.StartsWith("Startup",StringComparison.Ordinal)&&p.CanRead&&p.CanWrite))
            property.SetValue(_state,property.GetValue(staged.Cli));
        transcript="Startup configuration loaded. Running configuration unchanged; reload or power cycle to apply.";
        ConfigurationChanged?.Invoke();return true;
    }
    internal bool EraseLocalStartup(out string transcript)
    {
        if(LocalConfigBlockReason.Length>0){transcript="% "+LocalConfigBlockReason;return false;}
        bool result=ExecuteLocalConfigAction(new[]{"write erase"},false,out transcript);
        if(!AwaitingEraseConfirmation)return result;
        transcript+="\n"+Prompt+" [confirm]\n"+Execute("");
        return !AwaitingEraseConfirmation;
    }

    internal string LocalConfigBlockReason=>RemoteSession?"Return to the local device CLI before editing Config.":
        !_device.PoweredOn?"Device is powered off.":BootInProgress||_state.IsBooting?"Device is still booting.":
        AwaitingPassword||AwaitingConfirmation||AwaitingMotdBanner?"Finish the pending CLI password, confirmation or banner first.":
        _mode==0&&!string.IsNullOrEmpty(_state.Management.EnableSecret)?"Authenticate with enable in the CLI tab first.":"";

    internal bool ExecuteLocalConfigAction(IEnumerable<string> commands,bool configuration,out string transcript)
    {
        var lines=new List<string>();bool success=false;
        if(LocalConfigBlockReason.Length>0){transcript="% "+LocalConfigBlockReason;return false;}
        bool Send(string command)
        {
            string prompt=Prompt;string response=Execute(command);lines.Add(prompt+" "+command);
            if(response.Length>0)lines.Add(response);
            return !response.StartsWith('%')&&!AwaitingPassword&&!AwaitingConfirmation&&!AwaitingMotdBanner;
        }
        try
        {
            if(_mode==0&&!Send("enable"))return false;
            if(_mode!=1&&!Send("end"))return false;
            if(configuration&&!Send("configure terminal"))return false;
            foreach(string command in commands)if(!Send(command))return false;
            success=true;return true;
        }
        finally
        {
            // An error stops later commands, but never strands the GUI in an interface mode.
            if(_mode>1&&!AwaitingPassword&&!AwaitingConfirmation&&!AwaitingMotdBanner)Send("end");
            transcript=string.Join("\n",lines);
            if(success)ConfigurationChanged?.Invoke();
        }
    }
}
