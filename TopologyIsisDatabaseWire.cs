using System;
using System.Collections.Generic;
using System.Linq;

namespace CertExamStudio_V2._0;

internal sealed record IsisLspEntry(string Id,uint Sequence,ushort Checksum,ushort Lifetime);
internal sealed record IsisDatabasePdu(int Level,int Type,string Source,string Start,string End,IsisLspEntry[] Entries,byte[] Bytes);

// Remote-DIS database acquisition only. Does not originate or flood local LSPs.
internal static class IsisDatabaseCodec
{
    internal static uint U32(ReadOnlySpan<byte> b,int at)=>((uint)b[at]<<24)|((uint)b[at+1]<<16)|((uint)b[at+2]<<8)|b[at+3];
    internal static bool ChecksumValid(ReadOnlySpan<byte> p)
    {
        int a=0,b=0;foreach(byte x in p[12..]){a=(a+x)%255;b=(b+a)%255;}return a==0&&b==0;
    }
    internal static IsisDatabasePdu? Decode(byte[] frame,int level,out string error,bool allowAuth=false)
    {
        error="Malformed IS-IS database PDU";
        if(frame.Length<34||!TopologyEthernetFrames.Valid(frame)||!frame.AsSpan(0,6).SequenceEqual(TopologyIsisHelloWire.Destination(level)))return null;
        int length=CloudEthernetWire.R16(frame,12);
        if(length<20||length>1500||length+14>frame.Length||frame[14]!=0xfe||frame[15]!=0xfe||frame[16]!=3)return null;
        var p=frame.AsSpan(17,length-3);
        if(p[0]!=0x83||p[2]!=1||p[3] is not (0 or 6)||p[5]!=1||p[6]!=0||p[7] is not (0 or 3))return null;
        int type=p[4];int header=type==(level==1?18:20)?27:type==(level==1?24:25)?33:type==(level==1?26:27)?17:0;
        if(header==0||p.Length<header||p[1]!=header||CloudEthernetWire.R16(frame,25)!=p.Length)return null;
        bool lsp=header==27;string source="",start="",end="";var entries=new List<IsisLspEntry>();
        if(lsp)
        {
            string id=Convert.ToHexString(p.Slice(12,8));uint seq=U32(p,20);ushort sum=(ushort)((p[24]<<8)|p[25]);ushort life=(ushort)((p[10]<<8)|p[11]);
            if(id[..12] is "000000000000" or "FFFFFFFFFFFF"||seq==0||sum==0||(p[26]&level)==0||!ChecksumValid(p)){error="Invalid LSP identity, sequence, level or Fletcher checksum";return null;}
            entries.Add(new(id,seq,sum,life));
        }
        else
        {
            source=Convert.ToHexString(p.Slice(10,7));if(source[..12] is "000000000000" or "FFFFFFFFFFFF")return null;
            if(header==33){start=Convert.ToHexString(p.Slice(17,8));end=Convert.ToHexString(p.Slice(25,8));if(string.CompareOrdinal(start,end)>0)return null;}
        }
        var seen=new HashSet<string>();
        for(int at=header;at<p.Length;)
        {
            if(at+2>p.Length)return null;int kind=p[at++],n=p[at++];if(at+n>p.Length)return null;var v=p.Slice(at,n);at+=n;
            if(kind==10&&!allowAuth){error="Authenticated database PDU unsupported";return null;}
            if(!lsp&&kind==12){error="Unverified SNP checksum TLV unsupported";return null;}
            if(!lsp&&kind==9)
            {
                if(n==0||n%16!=0)return null;
                for(int i=0;i<n;i+=16)
                {
                    string id=Convert.ToHexString(v.Slice(i+2,8));uint seq=U32(v,i+10);ushort sum=(ushort)((v[i+14]<<8)|v[i+15]);ushort life=(ushort)((v[i]<<8)|v[i+1]);
                    if(id[..12] is "000000000000" or "FFFFFFFFFFFF"||!seen.Add(id)||header==33&&(seq==0||sum==0||string.CompareOrdinal(id,start)<0||string.CompareOrdinal(id,end)>0))return null;
                    entries.Add(new(id,seq,sum,life));
                }
            }
        }
        error="";return new(level,type,source,start,end,entries.ToArray(),p.ToArray());
    }
    internal static byte[] Request(byte[] mac,string system,int level,IEnumerable<string> ids)
    {
        var list=ids.Distinct().OrderBy(x=>x,StringComparer.Ordinal).Take(60).ToArray();
        var p=new List<byte>{0x83,17,1,0,(byte)(level==1?26:27),1,0,3,0,0};
        p.AddRange(Convert.FromHexString(system));p.Add(0);
        foreach(var chunk in list.Chunk(15))
        {
            p.Add(9);p.Add((byte)(chunk.Length*16));foreach(string id in chunk){p.Add(0);p.Add(0);p.AddRange(Convert.FromHexString(id));p.AddRange(new byte[6]);}
        }
        p[8]=(byte)(p.Count>>8);p[9]=(byte)p.Count;
        var f=new byte[Math.Max(60,17+p.Count)];TopologyIsisHelloWire.Destination(level).CopyTo(f,0);mac.CopyTo(f,6);CloudEthernetWire.W16(f,12,3+p.Count);f[14]=0xfe;f[15]=0xfe;f[16]=3;p.ToArray().CopyTo(f,17);return f;
    }
}

internal static partial class TopologyIsisWire
{
    private sealed class Lsp(IsisLspEntry entry,byte[] bytes,double now)
    {
        internal IsisLspEntry Entry=entry;internal byte[] Bytes=bytes;
        internal double Expires=now+entry.Lifetime;internal bool Purged=entry.Lifetime==0;
        internal double RemoveAt=entry.Lifetime==0?now+60:double.PositiveInfinity;
    }
    private sealed class Database
    {
        internal string Dis="",LanId="",Last="Waiting for a confirmed remote DIS";
        internal readonly Dictionary<string,Lsp> Lsps=new();
        internal readonly Dictionary<string,IsisLspEntry> Pending=new();
        internal readonly Dictionary<string,IsisLspEntry> Inventory=new();
        internal bool FullInventory;internal double InventoryAt,NextRequest;internal string LastRequested="";
        internal long ReceivedLsp,ReceivedCsnp,ReceivedPsnp,Requests,Dropped,Expired;
    }
    private static void DatabaseEvent(NetworkTopologyData t,Endpoint e,string detail)=>
        TopologyIsisRouting.RecordWire(t,e.Config.Router,$"%ISIS-5-WIRE_DATABASE: L{e.Config.Level} on {e.Config.Port}: {detail}; {(e.Config.Routes?"physical IPv4 leaf route exchange; no transit SPF":e.Config.Originate?"physical remote database acquisition; local topology LSP exchange enabled; SPF/routes pending":"physical remote database acquisition only; local origination/SPF/routes pending")}");
    private static Peer? RemoteDis(Endpoint e,double now)=>e.Peers.Values
        .Where(p=>p.Up&&p.Last+p.Hold>now&&p.Priority>0&&p.LanId.Length==14&&p.LanId[..12]==p.SystemId&&p.LanId[12..]!="00")
        .OrderByDescending(p=>p.Priority).ThenByDescending(p=>p.Mac,StringComparer.Ordinal).FirstOrDefault();
    private static Database DatabaseState(NetworkTopologyData t,Runtime r,Endpoint e)
    {
        var peer=e.Config.Database?RemoteDis(e,r.Clock()):null;string dis=peer?.SystemId??"",lan=peer?.LanId??"";
        if(e.Db.Dis!=dis||e.Db.LanId!=lan)
        {
            bool had=e.Db.Dis.Length>0;LeafClear(t,e,"remote DIS or LAN ID changed");LocalWithdraw(t,r,e,"remote DIS or LAN ID changed");e.Db=new(){Dis=dis,LanId=lan};
            if(dis.Length>0)DatabaseEvent(t,e,$"Remote DIS {dis}, LAN ID {lan}; acquisition started");
            else if(had)DatabaseEvent(t,e,"Remote DIS lost; received database cleared");
        }
        return e.Db;
    }
    private static int Compare(IsisLspEntry a,IsisLspEntry b)
    {
        int n=a.Sequence.CompareTo(b.Sequence);if(n!=0)return n;n=a.Checksum.CompareTo(b.Checksum);if(n!=0)return n;
        return (a.Lifetime==0).CompareTo(b.Lifetime==0);
    }
    private static bool Matches(Lsp local,IsisLspEntry remote)=>Compare(local.Entry,remote)>=0;
    private static void DatabasePoll(NetworkTopologyData t,Runtime r,Endpoint e)
    {
        var db=DatabaseState(t,r,e);if(!e.Config.Database||db.Dis.Length==0)return;double now=r.Clock();
        foreach(var pair in db.Lsps.ToArray())
        {
            var lsp=pair.Value;
            if(!lsp.Purged&&now>=lsp.Expires)
            {
                db.Lsps.Remove(pair.Key);db.Expired++;DatabaseEvent(t,e,$"LSP {pair.Key} lifetime expired");
                if(db.Inventory.TryGetValue(pair.Key,out var wanted)&&wanted.Lifetime>0&&db.Pending.Count<512)db.Pending[pair.Key]=wanted;
            }
            else if(lsp.Purged&&now>=lsp.RemoveAt)db.Lsps.Remove(pair.Key);
        }
        if(db.Pending.Count==0||now<db.NextRequest)return;db.NextRequest=now+5;
        // Rotate so inventories larger than one PDU do not starve later IDs.
        var ordered=db.Pending.Keys.OrderBy(x=>x,StringComparer.Ordinal).ToArray();
        var ids=ordered.Where(x=>string.CompareOrdinal(x,db.LastRequested)>0).Concat(ordered.Where(x=>string.CompareOrdinal(x,db.LastRequested)<=0)).Take(60).ToArray();
        if(TopologyCloudBridge.SendIsis(t,e.Config.Cloud,e.Config.Router,e.Config.Port,IsisDatabaseCodec.Request(TopologyCloudDhcpWire.Mac(e.Config.Mac),e.Config.SystemId,e.Config.Level,ids)))
        {
            db.Requests++;db.LastRequested=ids[^1];
        }
    }
    private static void DatabaseReceive(NetworkTopologyData t,Runtime r,Endpoint e,byte[] frame)
    {
        if(!e.Config.Database){e.Ignored++;e.Last="LSP/SNP ignored: database synchronization pending";return;}
        var db=DatabaseState(t,r,e);var peer=RemoteDis(e,r.Clock());
        if(peer==null||Convert.ToHexString(frame.AsSpan(6,6))!=peer.Mac){db.Dropped++;db.Last="Database PDU requires the confirmed remote DIS source SNPA";return;}
        var pdu=IsisDatabaseCodec.Decode(frame,e.Config.Level,out string error);
        if(pdu==null){db.Dropped++;db.Last=error;return;}
        if(pdu.Type is 24 or 25 or 26 or 27)
        {
            if(pdu.Source[..12]!=peer.SystemId){db.Dropped++;db.Last="SNP source system ID does not match remote DIS";return;}
            if(pdu.Type is 26 or 27)
            {
                db.ReceivedPsnp++;db.Last="Remote PSNP observed";
                if(e.Config.Originate&&e.Local.Entry is {} own&&pdu.Entries.Any(x=>x.Id==own.Id&&x.Sequence==0&&x.Checksum==0&&x.Lifetime==0))
                {e.Local.Confirmed=false;e.Local.Last="Remote DIS requested local LSP; retransmission scheduled";}
                return;
            }
            if(pdu.Source!=peer.SystemId+"00"){db.Dropped++;db.Last="CSNP source ID must be remote DIS system ID with zero circuit ID";return;}
            if(pdu.Entries.Length>512){db.Dropped++;db.Last="CSNP inventory limit 512";return;}
            var additions=pdu.Entries.Where(x=>!db.Inventory.ContainsKey(x.Id)).Count();
            if(db.Inventory.Count+additions>512){db.Dropped++;db.Last="CSNP inventory limit 512";return;}
            db.ReceivedCsnp++;db.InventoryAt=r.Clock();
            if(pdu.Start=="0000000000000000"&&pdu.End=="FFFFFFFFFFFFFFFF")
            {db.Inventory.Clear();db.Pending.Clear();db.FullInventory=true;}
            else
            {
                // Replace only the advertised range; do not infer other segments.
                foreach(string id in db.Inventory.Keys.Where(id=>string.CompareOrdinal(id,pdu.Start)>=0&&string.CompareOrdinal(id,pdu.End)<=0).ToArray()){db.Inventory.Remove(id);db.Pending.Remove(id);}
                db.FullInventory=false;
            }
            foreach(var entry in pdu.Entries)
            {
                if(entry.Id.StartsWith(e.Config.SystemId,StringComparison.Ordinal))
                {
                    if(e.Config.Originate&&entry.Id==LocalId(e))
                    {LocalObserve(t,r,e,entry,true);db.Inventory[entry.Id]=entry;}
                    else db.Last="Remote advertises unsupported local-system LSP";
                    continue;
                }
                db.Inventory[entry.Id]=entry;
                if(!db.Lsps.TryGetValue(entry.Id,out var local)||!Matches(local,entry))db.Pending[entry.Id]=entry;else db.Pending.Remove(entry.Id);
            }
            if(e.Config.Originate&&e.Local.Entry is {} ownEntry&&string.CompareOrdinal(ownEntry.Id,pdu.Start)>=0&&string.CompareOrdinal(ownEntry.Id,pdu.End)<=0&&!pdu.Entries.Any(x=>x.Id==ownEntry.Id))
            {e.Local.Confirmed=false;e.Local.Last="Local LSP absent from covering CSNP; retransmission scheduled";}
            db.Last=$"Remote CSNP accepted; {db.Pending.Count} entries requested; {(db.FullInventory?"full-range":"partial-range")} inventory";
            return;
        }
        var incoming=pdu.Entries.Single();
        if(incoming.Id.StartsWith(e.Config.SystemId,StringComparison.Ordinal))
        {
            if(e.Config.Originate&&incoming.Id==LocalId(e))
            {LocalObserve(t,r,e,incoming,false);db.Last="Self-originated LSP inspected; not imported into remote cache";}
            else {db.Dropped++;db.Last="Local-system LSP rejected; local origination pending or unsupported fragment";}
            return;
        }
        if(db.Lsps.TryGetValue(incoming.Id,out var old))
        {
            int order=Compare(incoming,old.Entry);
            if(order<0){db.Last="Older LSP ignored";return;}
            if(order==0)
            {
                if(!old.Purged)old.Expires=Math.Min(old.Expires,r.Clock()+incoming.Lifetime);
                db.Last="Duplicate LSP accepted without extending lifetime";return;
            }
        }
        else if(db.Lsps.Count>=512){db.Dropped++;db.Last="Received LSP cache limit 512";return;}
        db.Lsps[incoming.Id]=new(incoming,pdu.Bytes,r.Clock());db.ReceivedLsp++;
        if(db.Pending.TryGetValue(incoming.Id,out var expected)&&Compare(incoming,expected)>=0)db.Pending.Remove(incoming.Id);
        db.Last=incoming.Lifetime==0?"LSP purge accepted":"LSP checksum verified and cached";
        DatabaseEvent(t,e,$"LSP {incoming.Id} sequence {incoming.Sequence:X8} {(incoming.Lifetime==0?"purged":"accepted")}");
    }
    private static IEnumerable<string> DatabaseDiagnostics(NetworkTopologyData t,Runtime r,Endpoint e)
    {
        if(!e.Config.Database)yield break;
        var db=DatabaseState(t,r,e);
        yield return $"  Database: remote-DIS receive/request preview; DIS {(db.Dis.Length>0?db.Dis:"none")}, LAN ID {db.LanId}; cache {db.Lsps.Count}/512, pending {db.Pending.Count}/512; inventory {db.Inventory.Count}, matched {db.Inventory.Values.Count(x=>InventoryMatches(e,x))}; LSP accepted {db.ReceivedLsp}, CSNP {db.ReceivedCsnp}, PSNP observed {db.ReceivedPsnp}, PSNP requests sent {db.Requests}, dropped {db.Dropped}, expired {db.Expired}; {db.Last}";
        if(e.Config.Routes)yield return "  Leaf route preview: direct remote DIS prefixes including default, selected passive connected prefixes and filtered internal EIGRP/OSPF exports; no transit SPF, local DIS, other redistribution or fragmented LSP support.";
        else if(e.Config.Originate)yield return "  Exchange preview: local overloaded topology LSP only; no local DIS/pseudonode origination, transit flooding, SPF or physical routes. DIS inventory match is not full LSDB synchronization.";
        else yield return "  Acquisition only: no local DIS/pseudonode LSPs, local LSP origination, database flooding, SPF or physical routes. Inventory match does not mean bidirectional LSDB synchronization.";
        foreach(var lsp in db.Lsps.Values.OrderBy(x=>x.Entry.Id))
            yield return $"    LSP {lsp.Entry.Id} seq {lsp.Entry.Sequence:X8} checksum {lsp.Entry.Checksum:X4} lifetime {(lsp.Purged?0:Math.Max(0,(int)Math.Ceiling(lsp.Expires-r.Clock())))}s{(lsp.Purged?" PURGE":"")}";
    }
}
