using System;
using System.Linq;
using System.Collections.Generic;
using System.Text.Json;

namespace CertExamStudio_V2._0;

internal static partial class TopologyCloudBridge
{
    // Interface-overload PAT shares the CLI translation table. A live session
    // removes only its own mappings on disconnect or configuration change.
    private static string RoutedNatSignature(TopologyDevice d)=>JsonSerializer.Serialize(d.Cli.RoutingFeatures.Nat)+
        JsonSerializer.Serialize(d.Cli.Running.Select(p=>new{p.Key,p.Value.Address,p.Value.AdminUp}))+
        JsonSerializer.Serialize(d.Cli.RoutingFeatures.AccessLists.Select(a=>new{a.Name,a.Extended,Rules=a.Rules.Select(r=>new{
            r.Sequence,r.Permit,r.Protocol,r.Source,r.SourceWildcard,r.Destination,r.DestinationWildcard,r.SourcePort,r.DestinationPort,r.IcmpType})}));
    private static void RoutedNatPrune(Session s)
    {
        foreach(var group in s.Routing.Translations.GroupBy(x=>x.Device).ToArray())
        {
            var d=group.Key;string signature=RoutedNatSignature(d);var n=d.Cli.RoutingFeatures.Nat;TopologyNat.Expire(n);
            foreach(var item in group.ToArray())
            {
                if(!ReferenceEquals(n,item.Settings)||signature!=item.Signature)
                    item.Settings.State.Entries.RemoveAll(e=>ReferenceEquals(e,item.Entry));
                if(!ReferenceEquals(n,item.Settings)||!n.State.Entries.Any(e=>ReferenceEquals(e,item.Entry)))s.Routing.Translations.Remove(item);
            }
        }
    }
    private static bool NatTransport(byte[] ip)
    {
        if(ip[9]==1)return ip.Length>=28&&TopologyCloudDhcpWire.Checksum(ip.AsSpan(20))==0&&
            (ip[20] is 0 or 8&&ip[21]==0 || ip[20] is 3 or 11&&ip.Length>=56&&CloudEthernetWire.R16(ip,30)>=28&&IpHeader(ip[28..],false)&&
                (ip[37] is 6 or 17 || ip[37]==1&&ip[48]==8&&ip[49]==0));
        if(ip[9]==17)return LocalUdp(ip);
        if(ip[9]!=6||ip.Length<40||ip[32]>>4<5||(ip[32]>>4)*4>ip.Length-20)return false;
        var pseudo=new byte[12+ip.Length-20];ip.AsSpan(12,8).CopyTo(pseudo);pseudo[9]=6;
        CloudEthernetWire.W16(pseudo,10,ip.Length-20);ip.AsSpan(20).CopyTo(pseudo.AsSpan(12));
        return TopologyCloudDhcpWire.Checksum(pseudo)==0;
    }
    // Incremental repair works even when an ICMP error quotes only eight
    // transport bytes. Missing TCP checksum fields are never read or written.
    private static void NatChecksum(byte[] bytes,int offset,int oldValue,int newValue,bool udp=false)
    {
        if(offset+2>bytes.Length||oldValue==newValue)return;
        int original=CloudEthernetWire.R16(bytes,offset);if(udp&&original==0)return;
        uint sum=(uint)((~original&65535)+(~oldValue&65535)+newValue);
        while(sum>>16!=0)sum=(sum&65535)+(sum>>16);
        int value=(int)(~sum&65535);CloudEthernetWire.W16(bytes,offset,udp&&value==0?65535:value);
    }
    private static void NatFlow(byte[] bytes,int start,uint source,uint destination,int sourcePort,int destinationPort)
    {
        byte protocol=bytes[start+9];int transport=start+20;
        int checksum=protocol==6?transport+16:protocol==17?transport+6:transport+2;
        void Word(int offset,int value,bool pseudo)
        {
            int old=CloudEthernetWire.R16(bytes,offset);
            if(!pseudo||protocol is 6 or 17)NatChecksum(bytes,checksum,old,value,protocol==17);
            CloudEthernetWire.W16(bytes,offset,value);
        }
        Word(start+12,(int)(source>>16),true);Word(start+14,(int)(source&65535),true);
        Word(start+16,(int)(destination>>16),true);Word(start+18,(int)(destination&65535),true);
        if(protocol is 6 or 17){Word(transport,sourcePort,false);Word(transport+2,destinationPort,false);}
        else if(protocol==1&&bytes[transport] is 0 or 8)Word(transport+4,bytes[transport]==8?sourcePort:destinationPort,false);
        CloudEthernetWire.W16(bytes,start+10,0);CloudEthernetWire.W16(bytes,start+10,TopologyCloudDhcpWire.Checksum(bytes.AsSpan(start,20)));
    }
    internal static byte[] NatRewrite(byte[] ip,TopologyAccessLists.Packet translated)
    {
        var result=(byte[])ip.Clone();NatFlow(result,0,translated.Source,translated.Destination,translated.SourcePort,translated.DestinationPort);
        if(translated.Quote is {} q)
        {
            NatFlow(result,28,q.Source,q.Destination,q.SourcePort,q.DestinationPort);
            CloudEthernetWire.W16(result,22,0);CloudEthernetWire.W16(result,22,TopologyCloudDhcpWire.Checksum(result.AsSpan(20)));
        }
        return result;
    }
    private static bool RoutedNatOutgoing(Session s,TopologyDevice d,string ingress,string egress,ref byte[] ip,out TopologyNat.Entry? entry)
    {
        entry=null;RoutedNatPrune(s);var n=d.Cli.RoutingFeatures.Nat;
        if(n.Interfaces.GetValueOrDefault(ingress)!="inside"||n.Interfaces.GetValueOrDefault(egress)!="outside")return true;
        var original=IpPolicy(ip);var translated=original;
        if(!n.Rules.Any(r=>r.Interface==egress&&TopologyNat.Selected(d,r.AccessList,original)))return true;
        // Only echo, UDP and TCP have a supported source identifier in this stage.
        if(!NatTransport(ip))return false;
        if(ip[9]==1&&ip[20]!=8)return true; // Replies/errors to outside-initiated flows retain their routed source.
        if(!TopologyNat.Outgoing(d,ingress,egress,ref translated))return false;
        if(translated==original)return true;
        entry=n.State.Entries.FirstOrDefault(e=>e.Local==original.Source&&e.Global==translated.Source&&e.Protocol==original.Protocol&&
            e.LocalPort==original.SourcePort&&e.GlobalPort==translated.SourcePort&&e.Remote==original.Destination&&e.RemotePort==original.DestinationPort&&e.Outside==egress);
        if(entry==null)return false;
        var owned=entry;
        if(!s.Routing.Translations.Any(e=>ReferenceEquals(e.Entry,owned)))s.Routing.Translations.Add((d,n,entry,RoutedNatSignature(d)));
        ip=NatRewrite(ip,translated);return true;
    }
    private static bool RoutedNatIncoming(Session s,TopologyDevice d,string ingress,ref byte[] ip)
    {
        RoutedNatPrune(s);var n=d.Cli.RoutingFeatures.Nat;
        if(n.Rules.Count==0||n.Interfaces.GetValueOrDefault(ingress)!="outside")return true;
        if(!NatTransport(ip))return false;
        var original=IpPolicy(ip);var translated=TopologyNat.Incoming(d,ingress,original);
        if(translated!=original)ip=NatRewrite(ip,translated);
        return true;
    }
}
