using System;
using System.Collections.Generic;
using System.Linq;
namespace CertExamStudio_V2._0;
public sealed partial class TopologyCliEngine
{
    private static IEnumerable<string[]> IgpOptions(string[] prefix,List<string[]> options)
    {
        yield return prefix;
        for(int i=0;i<options.Count;i++)foreach(var form in IgpOptions(prefix.Concat(options[i]).ToArray(),options.Where((_,n)=>n!=i).ToList()))yield return form;
    }
    private IEnumerable<string[]> IgpRedistributionGrammar(int mode)
    {
        if(mode==6)
        {
            yield return new[]{"no","redistribute","isis"};
            yield return new[]{"no","redistribute","isis","<tag>"};
            if(IsNxos)
                yield return new[]{"redistribute","isis","<tag>","route-map","<name>"};
            else
            {
                List<string[]> options=new(){new[]{"subnets"},new[]{"metric","<metric>"},new[]{"metric-type","<type>"},new[]{"tag","<tag>"},new[]{"route-map","<name>"}};
                yield return new[]{"no","redistribute","rip"};
                foreach(var form in IgpOptions(new[]{"redistribute","rip"},options))yield return form;
                foreach(var form in IgpOptions(new[]{"redistribute","isis"},options))yield return form;
                foreach(var form in IgpOptions(new[]{"redistribute","isis","<tag>"},options))yield return form;
            }
        }
        if(mode==6)foreach(var form in IgpOptions(new[]{"redistribute","eigrp","<as>"},new(){new[]{"subnets"},new[]{"metric","<metric>"},new[]{"metric-type","<type>"},new[]{"tag","<tag>"},new[]{"route-map","<name>"}}))yield return form;
        if(mode==7){foreach(var form in IgpOptions(new[]{"redistribute","ospf","<process>"},new(){new[]{"metric","<bw>","<delay>","<reliability>","<load>","<mtu>"},new[]{"route-map","<name>"},new[]{"match","<route-types>"}})){
            if(form.Contains("<route-types>"))
            {
                foreach(var match in new[]{"internal","external 1","external 2","external 1 2","internal external 1","internal external 2","internal external 1 2"})
                    yield return form.SelectMany(x=>x=="<route-types>"?match.Split(' '):new[]{x}).ToArray();
            }
            else yield return form;
        }yield return new[]{"default-metric","<bw>","<delay>","<reliability>","<load>","<mtu>"};yield return new[]{"no","default-metric"};}
        if(mode==7&&!IsNxos)
        {
            List<string[]> options=new(){new[]{"metric","<bw>","<delay>","<reliability>","<load>","<mtu>"},new[]{"route-map","<name>"}};
            foreach(var form in IgpOptions(new[]{"redistribute","rip"},options))yield return form;
            yield return new[]{"no","redistribute","rip"};
            foreach(var form in IgpOptions(new[]{"redistribute","isis"},options))yield return form;
            foreach(var form in IgpOptions(new[]{"redistribute","isis","<tag>"},options))yield return form;
            yield return new[]{"no","redistribute","isis"};
            yield return new[]{"no","redistribute","isis","<tag>"};
        }
        if(mode is 6 or 7)yield return new[]{"no","redistribute",mode==6?"eigrp":"ospf",mode==6?"<as>":"<process>"};
        if(mode==10)yield return new[]{"set","metric","<bw>","<delay>","<reliability>","<load>","<mtu>"};
    }
    private bool ExecuteIgpRedistribution(string[] tokens,out string response)
    {
        response="";bool no=tokens[0]=="no";var v=no?tokens.Skip(1).ToArray():tokens;
        bool Seed(int at,out List<int> result){result=new();if(v.Length<at+5)return false;for(int i=at;i<at+5;i++){if(!int.TryParse(v[i],out int n))return false;result.Add(n);}return TopologyIgpRedistribution.ValidSeed(result);}
        if(_mode==10&&v.Length==7&&v[0]=="set"&&v[1]=="metric")
        {
            if(!Seed(2,out var metric)){response="% Invalid EIGRP seed metric.";return true;}
            var map=_state.RouteMaps.FirstOrDefault(m=>m.Name.Equals(_routeMapName,StringComparison.OrdinalIgnoreCase)&&m.Sequence==_routeMapSequence);if(map==null){response="% No active route-map sequence.";return true;}map.SetEigrpMetric=metric;map.SetMetric=null;ConfigurationChanged?.Invoke();return true;
        }
        if(_mode==7&&v[0]=="default-metric")
        {
            if(!no&&!Seed(1,out _)){response="% Invalid EIGRP seed metric.";return true;}
            _state.RoutingFeatures.EigrpDefaultMetric=no?null:v.Skip(1).Select(int.Parse).ToList();ConfigurationChanged?.Invoke();return true;
        }
        bool isis=(_mode is 6 or 7)&&v.Length>=2&&v[0]=="redistribute"&&v[1]=="isis";
        bool rip=(_mode is 6 or 7)&&!IsNxos&&v.Length>=2&&v[0]=="redistribute"&&v[1]=="rip";
        if(!isis&&!rip&&(_mode is not (6 or 7)||v.Length<3||v[0]!="redistribute"||v[1]!=(_mode==6?"eigrp":"ospf")))return false;
        bool nexus=IsNxos;
        int source=0, start=3;
        string isisTag="";
        if(isis)
        {
            start=2;
            if(v.Length>2&&(no||nexus||v[2] is not ("subnets" or "metric" or "metric-type" or "tag" or "route-map")))
                isisTag=v[start++];
            if(nexus&&isisTag.Length==0){response="% Specify an IS-IS instance tag.";return true;}
        }
        if(rip)start=2;
        if(!isis&&!rip&&(!int.TryParse(v[2],out source)||source<1||source>65535)){response="% Source process or AS must be 1 through 65535.";return true;}
        var f=_state.RoutingFeatures;
        if(no&&rip){if(_mode==6)f.OspfRipImport=null;else f.EigrpRipImport=null;ConfigurationChanged?.Invoke();return true;}
        if(no&&isis)
        {
            var existing=_mode==6?f.OspfIsisImport:f.EigrpIsisImport;
            if(existing?.IsisTag.Equals(isisTag,nexus?StringComparison.Ordinal:StringComparison.OrdinalIgnoreCase)==true)
            {
                if(_mode==6)f.OspfIsisImport=null;else f.EigrpIsisImport=null;
                ConfigurationChanged?.Invoke();
            }
            return true;
        }
        if(no){if(_mode==6&&f.OspfEigrpImport.Source==source)f.OspfEigrpImport=new();if(_mode==7&&f.EigrpOspfImport.Source==source)f.EigrpOspfImport=new();ConfigurationChanged?.Invoke();return true;}
        var settings=new TopologyIgpImport{Source=source,IsisTag=isisTag,Subnets=isis&&nexus,NxosSyntax=isis&&nexus};
        for(int at=start;at<v.Length;)
        {
            string option=v[at++];
            if(option=="subnets")settings.Subnets=true;
            else if(option=="match"&&_mode==7)
            {
                settings.ExplicitMatch=true;settings.OspfTypes=0;
                if(at<v.Length&&v[at]=="internal"){settings.OspfTypes|=1;at++;}
                if(at<v.Length&&v[at]=="external")
                {at++;while(at<v.Length&&v[at] is "1" or "2"){settings.OspfTypes|=v[at++]=="1"?2:4;}}
                if(settings.OspfTypes==0){response="% Select internal and/or external 1 or 2.";return true;}
            }
            else if(option=="route-map"&&at<v.Length)settings.RouteMap=v[at++];
            else if(option=="metric"&&_mode==7){if(!Seed(at,out var seed)){response="% Invalid EIGRP seed metric.";return true;}settings.Seed=seed;at+=5;}
            else if(option=="metric"&&at<v.Length&&int.TryParse(v[at++],out int m)&&m>=1&&m<=16777214)settings.Metric=m;
            else if(option=="metric-type"&&at<v.Length&&int.TryParse(v[at++],out int mt)&&mt is 1 or 2)settings.MetricType=mt;
            else if(option=="tag"&&at<v.Length&&uint.TryParse(v[at++],out uint tag)){settings.Tag=tag;settings.TagConfigured=true;}
            else {response="% Invalid redistribution option or metric.";return true;}
        }
        if(rip&&_mode==7)f.EigrpRipImport=settings;else if(rip)f.OspfRipImport=settings;else if(isis&&_mode==7)f.EigrpIsisImport=settings;else if(isis)f.OspfIsisImport=settings;else if(_mode==6)f.OspfEigrpImport=settings;else f.EigrpOspfImport=settings;ConfigurationChanged?.Invoke();return true;
    }
}

