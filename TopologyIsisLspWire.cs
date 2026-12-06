using System;
using System.Collections.Generic;
using System.Linq;

namespace CertExamStudio_V2._0;

internal static partial class TopologyIsisWire
{
    // A single non-pseudonode fragment with forced overload. Topology-only by
    // default; the separate leaf option adds bounded selected passive prefixes and filtered EIGRP routes.
    private sealed class LocalOrigin
    {
        internal byte[]? Pdu;
        internal IsisLspEntry? Entry;
        internal double Created,NextSend,NextRefresh;
        internal bool Confirmed;
        internal long Sent,Confirmations,Fightbacks;
        internal string Last="Waiting for confirmed remote DIS",PrefixSignature="";
    }
    private static string OriginKey(Endpoint e)=>e.Config.SystemId+"|"+e.Config.Level;
    private static string LocalId(Endpoint e)=>e.Config.SystemId+"0000";
    private static string? OriginBlocked(Runtime r,Endpoint e)
    {
        if(!e.Config.Originate)return "Local LSP preview disabled";
        if(!e.Config.Wide)return "Requires metric-style wide";
        if(e.Config.Metric is <0 or >16777214)return "Link metric must be 0..16777214";
        // Do not originate different versions of the same LSP on different LANs.
        // Multi-interface origination requires an aggregated node LSDB first.
        if(r.Endpoints.Values.Count(x=>x.Config.Level==e.Config.Level&&
            (x.Config.Router==e.Config.Router||x.Config.SystemId==e.Config.SystemId))!=1)
            return "Requires one physical IS-IS interface and unique system ID per level";
        return null;
    }
    private static void OriginEvent(NetworkTopologyData t,Endpoint e,string reason)=>
        TopologyIsisRouting.RecordWire(t,e.Config.Router,$"%ISIS-5-WIRE_LSP: L{e.Config.Level} on {e.Config.Port}: {reason}; {(e.Config.Routes?"local leaf LSP; overload forced; no transit routing":"local topology-only LSP; overload forced; SPF/routes pending")}");
    private static byte[] OriginPdu(Endpoint e,uint sequence)
    {
        var c=e.Config;var area=Convert.FromHexString(c.Area);
        var p=new List<byte>{0x83,27,1,0,(byte)(c.Level==1?18:20),1,0,3,0,0,4,0xb0}; // 1200-second lifetime
        p.AddRange(Convert.FromHexString(LocalId(e)));p.AddRange(new[]{(byte)(sequence>>24),(byte)(sequence>>16),(byte)(sequence>>8),(byte)sequence});
        // IS type is 1 for an L1-only system, otherwise 3 (including L2-only).
        p.AddRange(new byte[]{0,0,(byte)((c.Circuit==1?1:3)|4)});
        p.Add(1);p.Add((byte)(area.Length+1));p.Add((byte)area.Length);p.AddRange(area);
        p.AddRange(new byte[]{129,1,0xcc});
        if(c.Address!=0)p.AddRange(new byte[]{132,4,(byte)(c.Address>>24),(byte)(c.Address>>16),(byte)(c.Address>>8),(byte)c.Address});
        // RFC 5305 TLV 22: neighbor system+pseudonode ID, 24-bit metric,
        // and zero sub-TLV bytes. Only the selected remote DIS LAN is linked.
        p.Add(22);p.Add(11);p.AddRange(Convert.FromHexString(e.Db.LanId));
        p.AddRange(new[]{(byte)(c.Metric>>16),(byte)(c.Metric>>8),(byte)c.Metric,(byte)0});
        if(c.Routes)p.AddRange(IsisLeafCodec.EncodePrefixes(e.Leaf.Exports));
        p[8]=(byte)(p.Count>>8);p[9]=(byte)p.Count;
        int a=0,b=0;foreach(byte value in p.Skip(12)){a=(a+value)%255;b=(b+a)%255;}
        int x=((p.Count-25)*a-b)%255;if(x<=0)x+=255;int y=510-a-x;if(y>255)y-=255;
        p[24]=(byte)x;p[25]=(byte)y;return p.ToArray();
    }
    private static byte[] OriginFrame(Endpoint e,byte[] pdu,int lifetime)
    {
        var f=new byte[Math.Max(60,17+pdu.Length)];TopologyIsisHelloWire.Destination(e.Config.Level).CopyTo(f,0);
        TopologyCloudDhcpWire.Mac(e.Config.Mac).CopyTo(f,6);CloudEthernetWire.W16(f,12,pdu.Length+3);
        f[14]=f[15]=0xfe;f[16]=3;pdu.CopyTo(f,17);CloudEthernetWire.W16(f,27,lifetime);return f;
    }
    private static bool OriginCreate(NetworkTopologyData t,Runtime r,Endpoint e,uint floor=0)
    {
        string key=OriginKey(e);uint current=Math.Max(r.OriginSequences.GetValueOrDefault(key),floor);
        if(current==uint.MaxValue||!r.OriginSequences.ContainsKey(key)&&r.OriginSequences.Count>=512)
        {
            // Never wrap a live LSP sequence. Automatic max-sequence purge/wait
            // recovery belongs to a later complete flooding implementation.
            LocalWithdraw(t,r,e,"sequence exhausted");e.Local.Last="Sequence exhausted or identity limit reached; origination stopped";
            if(r.OriginSequences.ContainsKey(key)||r.OriginSequences.Count<512)r.OriginSequences[key]=current;return false;
        }
        uint sequence=current+1;r.OriginSequences[key]=sequence;var local=e.Local;
        local.Pdu=OriginPdu(e,sequence);local.Entry=new(LocalId(e),sequence,(ushort)((local.Pdu[24]<<8)|local.Pdu[25]),1200);
        local.Created=r.Clock();local.NextRefresh=r.Clock()+900;local.NextSend=Math.Max(r.Clock(),local.NextSend);local.Confirmed=false;
        local.PrefixSignature=e.Leaf.Signature;local.Last="New local LSP awaiting remote DIS CSNP confirmation";
        OriginEvent(t,e,$"LSP {LocalId(e)} sequence {sequence:X8} originated");return true;
    }
    private static void LocalWithdraw(NetworkTopologyData t,Runtime r,Endpoint e,string reason)
    {
        var local=e.Local;var pdu=local.Pdu;var entry=local.Entry;
        // Clear before sending: transport failure may reenter Disconnect/Clear.
        LeafClear(t,e,reason);local.Pdu=null;local.Entry=null;local.Confirmed=false;local.Last="Withdrawn: "+reason;
        if(pdu==null||entry==null)return;
        bool sent=TopologyCloudBridge.SendIsis(t,e.Config.Cloud,e.Config.Router,e.Config.Port,OriginFrame(e,pdu,0));
        OriginEvent(t,e,$"LSP {entry.Id} sequence {entry.Sequence:X8} withdrawn; zero-lifetime purge {(sent?"submitted":"not sent; remote lifetime must age out")}; {reason}");
    }
    private static void LocalPoll(NetworkTopologyData t,Runtime r,Endpoint e)
    {
        if(!e.Config.Originate)return;
        string? blocked=OriginBlocked(r,e);
        if(blocked!=null||e.Db.Dis.Length==0)
        {LocalWithdraw(t,r,e,blocked??"remote DIS unavailable");e.Local.Last=blocked??"Waiting for confirmed remote DIS";return;}
        var local=e.Local;UpdateExports(t,r,e);
        if(local.Pdu==null||r.Clock()>=local.NextRefresh||e.Config.Routes&&local.PrefixSignature!=e.Leaf.Signature)
            if(!OriginCreate(t,r,e))return;
        if(local.Confirmed||r.Clock()<local.NextSend)return;
        // Retry at most once per five seconds. Retries retain sequence/checksum
        // and age lifetime; only regeneration refreshes the 1200-second timer.
        local.NextSend=r.Clock()+5;
        int life=Math.Max(0,1200-(int)Math.Ceiling(r.Clock()-local.Created));
        if(TopologyCloudBridge.SendIsis(t,e.Config.Cloud,e.Config.Router,e.Config.Port,OriginFrame(e,local.Pdu!,life)))local.Sent++;
    }
    private static void LocalObserve(NetworkTopologyData t,Runtime r,Endpoint e,IsisLspEntry remote,bool csnp)
    {
        var local=e.Local;var own=local.Entry;
        if(OriginBlocked(r,e)!=null||e.Db.Dis.Length==0||own==null||remote.Id!=own.Id)return;
        if(remote.Sequence>own.Sequence||remote.Sequence==own.Sequence&&(remote.Checksum!=own.Checksum||remote.Lifetime==0))
        {
            // Includes stale self-originated copies after app restart. They are
            // not imported into the remote cache or treated as route data.
            local.Fightbacks++;OriginCreate(t,r,e,remote.Sequence);return;
        }
        if(remote.Sequence==own.Sequence&&remote.Checksum==own.Checksum&&remote.Lifetime>0)
        {
            if(csnp&&!local.Confirmed)
            {local.Confirmed=true;local.Confirmations++;local.Last="Current local LSP confirmed in remote DIS CSNP";OriginEvent(t,e,$"LSP {own.Id} sequence {own.Sequence:X8} confirmed in remote DIS CSNP");}
        }
        else {local.Confirmed=false;local.Last="Remote holds older local LSP; retransmission scheduled";}
    }
    private static bool InventoryMatches(Endpoint e,IsisLspEntry entry)=>
        e.Config.Originate&&e.Local.Entry is {} own&&entry.Id==own.Id?
            entry.Sequence==own.Sequence&&entry.Checksum==own.Checksum&&entry.Lifetime>0:
            e.Db.Lsps.TryGetValue(entry.Id,out var cached)&&Matches(cached,entry);
    private static IEnumerable<string> LocalDiagnostics(Runtime r,Endpoint e)
    {
        if(!e.Config.Originate)yield break;
        var local=e.Local;string? blocked=OriginBlocked(r,e);
        yield return $"  Local {(e.Config.Routes?"leaf":"topology")} LSP: overload forced; {(e.Config.Routes?$"selected IPv4 exports {e.Leaf.Exports.Length}":"no IP prefixes")}; remote DIS CSNP confirmed {local.Confirmed}; sent {local.Sent}, confirmations {local.Confirmations}, fightbacks {local.Fightbacks}; {blocked??local.Last}";
        if(local.Entry is {} own)yield return $"    Local LSP {own.Id} seq {own.Sequence:X8} checksum {own.Checksum:X4} lifetime {Math.Max(0,1200-(int)Math.Ceiling(r.Clock()-local.Created))}s; link {e.Db.LanId}, metric {e.Config.Metric}";
    }
}
