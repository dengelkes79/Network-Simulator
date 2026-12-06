using System;
using System.Collections.Generic;
using System.Linq;
namespace CertExamStudio_V2._0;

// Classic external vector accumulation. Link reliability/load are fixed at 255/1;
// the redistribution seed supplies its own reliability/load and MTU metadata.
internal static class TopologyEigrpExternalMetric
{
    internal static int Value(long bandwidth,long delay,int reliability,int load,int[] k)
    {
        double bw=10000000L/Math.Max(1,bandwidth);
        double score=k[0]*bw+k[1]*bw/(256d-load)+k[2]*delay;
        if(k[4]!=0)score*=k[4]/(double)(reliability+k[3]);
        return (int)Math.Min(int.MaxValue,Math.Max(0,256d*score));
    }
    private sealed record Label(TopologyDevice Device,long Bandwidth,long Delay,uint Hop,string Port);
    internal static (int Metric,uint NextHop,string Port)? Path(TopologyDevice origin,TopologyDevice target,NetworkTopologyData t,uint network,uint mask,IReadOnlyList<int> seed)
    {
        if(origin.Id==target.Id||!TopologyIgpRedistribution.ValidSeed(seed))return null;
        var k=origin.Cli.RoutingFeatures.EigrpControls.Weights;
        int Score(Label x)=>Value(x.Bandwidth,x.Delay,seed[2],seed[3],k);
        var pending=new List<Label>{new(origin,seed[0],seed[1],0,"")};
        var labels=new Dictionary<string,List<(long Bandwidth,long Delay)>>{{origin.Id,new(){(seed[0],seed[1])}}};
        while(pending.Count>0)
        {
            pending.Sort((a,b)=>Score(a).CompareTo(Score(b)));var x=pending[0];pending.RemoveAt(0);
            if(!labels[x.Device.Id].Contains((x.Bandwidth,x.Delay)))continue;
            if(x.Device.Id==target.Id)return (Score(x),x.Hop,x.Port);
            if(x.Device.Cli.RoutingFeatures.EigrpStub)continue;
            foreach(var edge in TopologyEigrpRouting.Neighbors(x.Device,t))
            {
                var reverse=TopologyEigrpRouting.Neighbors(edge.Peer,t).FirstOrDefault(e=>e.Peer.Id==x.Device.Id&&
                    x.Device.Cli.Running.TryGetValue(edge.Local,out var c)&&TopologyStaticRouting.ParseIp(c.Address,out uint ip)&&e.NextHop==ip);
                if(reverse.Peer==null||!TopologyEigrpControls.Permits(x.Device,edge.Local,"out",network,mask)||!TopologyEigrpControls.Permits(edge.Peer,reverse.Local,"in",network,mask))continue;
                var cfg=edge.Peer.Cli.Running[reverse.Local];
                long bw=Math.Min(x.Bandwidth,cfg.EigrpBandwidthKbps??1000000),delay=Math.Min(int.MaxValue,x.Delay+(cfg.EigrpDelayTensUsec??10));
                if(!labels.TryGetValue(edge.Peer.Id,out var best))labels[edge.Peer.Id]=best=new();
                if(best.Any(y=>y.Bandwidth>=bw&&y.Delay<=delay))continue;
                best.RemoveAll(y=>bw>=y.Bandwidth&&delay<=y.Delay);best.Add((bw,delay));
                pending.Add(new(edge.Peer,bw,delay,reverse.NextHop,reverse.Local));
            }
        }
        return null;
    }
}
