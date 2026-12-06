using System;
using System.Linq;
namespace CertExamStudio_V2._0;
public sealed partial class TopologyCliEngine
{
    private string SetIsisIpv6Interlevel(string[] words,bool enabled)
    {
        if(words.Length is not (6 or 8)||words[4]!="into"||
            (words[3],words[5]) is not (("level-1","level-2") or ("level-2","level-1"))||
            words.Length==8&&(words[6]!="route-map"||words[7].Length>64||
                words[7].Any(c=>!char.IsLetterOrDigit(c)&&c!='-'&&c!='_')))
            return "% Invalid IPv6 IS-IS interlevel policy.";
        var settings=SelectedIsisProcess;
        bool upward=words[3]=="level-1";
        string? configured=upward?settings.Ipv6UpPolicy:settings.Ipv6DownPolicy;
        if(!enabled&&words.Length==8&&!words[7].Equals(configured,StringComparison.OrdinalIgnoreCase))
            return "% Route-map does not match the configured IPv6 IS-IS policy.";
        string? policy=enabled?(words.Length==8?words[7]:""):null;
        if(upward)settings.Ipv6UpPolicy=policy;
        else settings.Ipv6DownPolicy=policy;
        ConfigurationChanged?.Invoke();
        return "";
    }

    private string SetIsisUpPolicy(bool enabled,string map)
    {
        if(map.Length>64||map.Any(c=>!char.IsLetterOrDigit(c)&&c!='-'&&c!='_'))return "% Invalid IS-IS route-map name.";
        var settings=SelectedIsisProcess;
        if(!enabled&&map.Length>0&&!settings.UpRouteMap.Equals(map,StringComparison.OrdinalIgnoreCase))return "% Route-map does not match the configured IS-IS upward policy.";
        settings.UpPolicyConfigured=enabled;settings.UpRouteMap=enabled?map:"";
        if(IsNxos)settings.NxosL1ToL2=enabled;
        ConfigurationChanged?.Invoke();return "";
    }
    private string SetIsisLeak(bool enabled,string map)
    {
        if(map.Length>64||map.Any(c=>!char.IsLetterOrDigit(c)&&c!='-'&&c!='_'))return "% Invalid IS-IS leak route-map name.";
        var settings=SelectedIsisProcess;
        if(!enabled&&map.Length>0&&!settings.LeakRouteMap.Equals(map,StringComparison.OrdinalIgnoreCase))return "% Route-map does not match the configured IS-IS leak policy.";
        settings.LeakL2ToL1=enabled;settings.LeakRouteMap=enabled?map:"";
        ConfigurationChanged?.Invoke();return "";
    }
}
