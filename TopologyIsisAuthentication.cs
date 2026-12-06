using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;

namespace CertExamStudio_V2._0;

public sealed class TopologyIsisAuthLevel
{
    public string Mode { get; set; } = "";
    public string Chain { get; set; } = "";
}

// Shared configuration for topology eligibility and internal encoded PDU authentication.
internal static class TopologyIsisAuthentication
{
    internal static TopologyIsisAuthLevel Settings(TopologyDevice d,string port,string level,bool lsp,TopologyIsisSettings? process=null)
    {
        var s=process??(d.Cli.Running.TryGetValue(port,out var iface)?d.Cli.RoutingFeatures.FindIsisProcess(iface.IsisProcessTag):null)??d.Cli.RoutingFeatures.Isis;
        return (lsp?s.LspAuthentication:s.HelloAuthentication.GetValueOrDefault(port))?.GetValueOrDefault(level)??new();
    }
    private static bool Configured(TopologyIsisAuthLevel s)=>s.Mode!=""||s.Chain!="";
    private static string Mode(TopologyIsisAuthLevel s)=>s.Mode==""?"text":s.Mode;
    private static string[] Keys(TopologyDevice d,TopologyIsisAuthLevel s,bool send)=>
        d.Cli.RoutingFeatures.Authentication.KeyChains.GetValueOrDefault(s.Chain,new())
            .Where(k=>k.Value.Length>0 && Encoding.UTF8.GetByteCount(k.Value)<= (Mode(s)=="text"?254:80) && TopologyKeyLifetimes.Active(d,s.Chain,k.Key,send))
            .OrderBy(k=>k.Key).Select(k=>k.Value).ToArray();
    // Authentication is verified before the internal packet decoders accept TLV 10.
    internal static byte[]? Protect(TopologyDevice device,string port,string level,bool database,byte[] pdu,TopologyIsisSettings? process=null)
    {
        var settings=Settings(device,port,level,database,process);
        if(!Configured(settings))return pdu;
        var key=Keys(device,settings,true).FirstOrDefault();
        if(key==null)return null;
        bool md5=Mode(settings)=="md5";
        var value=md5?new byte[16]:Encoding.UTF8.GetBytes(key);
        var bytes=new byte[pdu.Length+3+value.Length];
        if(bytes.Length>1490)return null;
        pdu.CopyTo(bytes,0);
        int offset=pdu.Length;
        bytes[offset]=10;bytes[offset+1]=(byte)(value.Length+1);bytes[offset+2]=(byte)(md5?54:1);
        int lengthOffset=pdu[4] is 15 or 16 or 17?17:8;
        CloudEthernetWire.W16(bytes,lengthOffset,bytes.Length);
        if(md5)value=Digest(bytes,offset+3,key);
        value.CopyTo(bytes,offset+3);
        if(bytes[4] is 18 or 20)IsisPacketCodec.SetLspChecksum(bytes);
        return bytes;
    }

    internal static bool Accepts(TopologyDevice device,string port,string level,bool database,byte[] pdu,bool send=false,TopologyIsisSettings? process=null)
    {
        if(pdu.Length<8||pdu[1]<8||pdu[1]>pdu.Length)return false;
        int auth=-1,length=0;
        for(int i=pdu[1];i<pdu.Length;)
        {
            if(i+2>pdu.Length)return false;
            int type=pdu[i++],size=pdu[i++];
            if(i+size>pdu.Length)return false;
            if(type==10)
            {
                if(auth>=0||size<2)return false;
                auth=i;length=size-1;
            }
            i+=size;
        }
        var settings=Settings(device,port,level,database,process);
        if(!Configured(settings))return auth<0;
        if(auth<0)return false;
        bool md5=Mode(settings)=="md5";
        if(pdu[auth]!=(md5?54:1)||md5&&length!=16)return false;
        var keys=Keys(device,settings,send);
        if(send)keys=keys.Take(1).ToArray();
        foreach(string key in keys)
        {
            var value=md5?Digest(pdu,auth+1,key):Encoding.UTF8.GetBytes(key);
            if(System.Security.Cryptography.CryptographicOperations.FixedTimeEquals(value,pdu.AsSpan(auth+1,length)))return true;
        }
        return false;
    }

    private static byte[] Digest(byte[] pdu,int offset,string key)
    {
        var input=pdu.ToArray();
        Array.Clear(input,offset,16);
        if(input[4] is 18 or 20)
        {
            input[10]=input[11]=0;
            input[24]=input[25]=0;
        }
        return System.Security.Cryptography.HMACMD5.HashData(Encoding.UTF8.GetBytes(key),input);
    }
    internal static bool HasPacketAuthentication(TopologyDevice device,string port,string level,bool database) =>
        Configured(Settings(device,port,level,database));

    internal static bool Matches(TopologyDevice a,string ap,TopologyDevice b,string bp,string level,bool lsp=false)
    {
        var ac=Settings(a,ap,level,lsp);var bc=Settings(b,bp,level,lsp);
        if(!Configured(ac)&&!Configured(bc))return true;
        if(!Configured(ac)||!Configured(bc)||Mode(ac)!=Mode(bc))return false;
        // IS-IS MD5 does not carry the local key-chain ID. Compare active secrets,
        // allowing different local IDs and key-chain names on the two routers.
        var sa=Keys(a,ac,true).FirstOrDefault();var sb=Keys(b,bc,true).FirstOrDefault();
        return sa!=null&&sb!=null&&Keys(b,bc,false).Contains(sa,StringComparer.Ordinal)&&Keys(a,ac,false).Contains(sb,StringComparer.Ordinal);
    }
    internal static void Append(StringBuilder sb,TopologyIsisSettings s,bool nxos)
    {
        void Levels(Dictionary<string,TopologyIsisAuthLevel> levels,bool hello)
        {
            foreach(var p in levels.OrderBy(x=>x.Key,StringComparer.Ordinal))
            {
                string prefix=hello?"isis ":"",level=p.Key=="L1"?"level-1":"level-2";
                if(p.Value.Mode!="")sb.Append("\n ").Append(prefix).Append(nxos?"authentication-type ":"authentication mode ")
                    .Append(nxos&&p.Value.Mode=="text"?"cleartext":p.Value.Mode).Append(' ').Append(level);
                if(p.Value.Chain!="")sb.Append("\n ").Append(prefix).Append("authentication key-chain ").Append(p.Value.Chain).Append(' ').Append(level);
            }
        }
        if(s.Enabled&&s.LspAuthentication.Count>0){sb.Append("\nrouter isis").Append(s.Tag==""?"":" "+s.Tag);Levels(s.LspAuthentication,false);sb.Append("\n!");}
        foreach(var p in s.HelloAuthentication.OrderBy(x=>x.Key,StringComparer.OrdinalIgnoreCase))
        {if(p.Value.Count==0)continue;sb.Append("\ninterface ").Append(p.Key);Levels(p.Value,true);sb.Append("\n!");}
    }
    internal static string Show(TopologyDevice d,string port)
    {
        if(!d.Cli.Running.ContainsKey(port))return "% Interface not found.";
        var lines=new List<string>{port+" IS-IS authentication (topology eligibility or internal packet validation)"};
        foreach(string level in new[]{"L1","L2"})
        {
            var s=Settings(d,port,level,false);
            lines.Add($"{level} Hello authentication: {(Configured(s)?Mode(s):"disabled")}; key chain {(s.Chain==""?"unset":s.Chain)}; active send key {(Keys(d,s,true).Length>0?"available":"unavailable")}");
            var p=Settings(d,port,level,true);
            lines.Add($"{level} LSP authentication: {(Configured(p)?Mode(p):"disabled")}; key chain {(p.Chain==""?"unset":p.Chain)}; active send key {(Keys(d,p,true).Length>0?"available":"unavailable")}");
        }
        return string.Join("\n",lines);
    }
}

public sealed partial class TopologyCliEngine
{
    private IEnumerable<string[]> IsisAuthenticationGrammar(int mode)
    {
        if(mode==1)return new[]{new[]{"show","clns","interface","<interface>"}};
        if(mode is not (3 or 13))return Array.Empty<string[]>();
        string p=mode==3?"isis ":"";
        string type=p+(IsNxos?"authentication-type":"authentication mode");
        var rules=new List<string>();
        foreach(string level in new[]{""," level-1"," level-2"})
        {
            foreach(string m in IsNxos?new[]{"md5","cleartext"}:new[]{"md5","text"})
            {rules.Add(type+" "+m+level);rules.Add("no "+type+" "+m+level);}
            rules.Add("no "+type+level);
            rules.Add(p+"authentication key-chain <name>"+level);
            rules.Add("no "+p+"authentication key-chain"+level);
            rules.Add("no "+p+"authentication key-chain <name>"+level);
        }
        return rules.Select(s=>s.Split(' '));
    }
    private bool ExecuteIsisAuthentication(string[] tokens,out string response)
    {
        response="";bool no=tokens[0]=="no";var t=no?tokens.Skip(1).ToArray():tokens;
        if(!no&&t.Length==4&&t[0]=="show"&&t[1]=="clns"&&t[2]=="interface")
        {var ports=InterfaceOptions(t[3]);response=ports.Length==1?TopologyIsisAuthentication.Show(_device,ports[0])+TopologyIsisRouting.LanInterfaceSummary(_device,ports[0],_topology):"% Invalid or ambiguous interface.";return true;}
        if(_mode is not (3 or 13))return false;
        bool hello=_mode==3;
        if(hello){if(t.Length==0||t[0]!="isis")return false;t=t.Skip(1).ToArray();}
        bool nx=IsNxos;
        bool type=nx?t.Length>0&&t[0]=="authentication-type":t.Length>1&&t[0]=="authentication"&&t[1]=="mode";
        bool chain=t.Length>1&&t[0]=="authentication"&&t[1]=="key-chain";
        if(!type&&!chain)return false;
        if(_device.Kind is not ("Router" or "Layer3Switch")){response="% IS-IS authentication requires a router or Layer 3 switch.";return true;}
        if(nx&&!_state.RoutingFeatures.NxosFeatures.Contains("isis")){response="% Enable feature isis first.";return true;}
        if(hello&&!_state.Running.ContainsKey(_iface)){response="% Interface not found.";return true;}
        int offset=nx&&type?1:2;
        var args=t.Skip(offset).ToList();string[] levels={"L1","L2"};
        if(args.Count>0&&args[^1] is "level-1" or "level-2"){levels=new[]{args[^1]=="level-1"?"L1":"L2"};args.RemoveAt(args.Count-1);}
        if(args.Count>1||!no&&args.Count!=1){response="% Invalid IS-IS authentication command.";return true;}
        string value=args.Count==0?"":args[0];
        if(type&&value!=""&&value!="md5"&&value!=(nx?"cleartext":"text")){response="% Unsupported IS-IS authentication mode.";return true;}
        if(chain&&value!=""&&(value.Length>64||value.Any(c=>!char.IsLetterOrDigit(c)&&c!='-'&&c!='_'))){response="% Invalid key-chain name.";return true;}
        var settings=_mode==13?SelectedIsisProcess:(_state.Running.TryGetValue(_iface,out var bound)?_state.RoutingFeatures.FindIsisProcess(bound.IsisProcessTag):null)??_state.RoutingFeatures.Isis;
        var map=hello?settings.HelloAuthentication.GetValueOrDefault(_iface,new()):settings.LspAuthentication;
        foreach(string level in levels)
        {
            var auth=map.GetValueOrDefault(level,new());
            if(type)auth.Mode=no?"":value=="cleartext"?"text":value;
            else if(!no)auth.Chain=value;
            else if(value==""||auth.Chain==value)auth.Chain="";
            if(auth.Mode==""&&auth.Chain=="")map.Remove(level);else map[level]=auth;
        }
        if(hello){if(map.Count==0)settings.HelloAuthentication.Remove(_iface);else settings.HelloAuthentication[_iface]=map;}
        ConfigurationChanged?.Invoke();return true;
    }
}
