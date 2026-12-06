using System;
using System.Linq;
using System.Collections.Generic;
using System.Text.RegularExpressions;

namespace CertExamStudio_V2._0
{
    public sealed partial class TopologyCliEngine
    {
        // Split only the first pipe: further bars belong to the regular expression (OR).
        private string ExecuteShowPipeline(string input)
        {
            if(AwaitingPassword || AwaitingMotdBanner || AwaitingReloadConfirmation || AwaitingEraseConfirmation)
                return ExecuteCore(input);
            int pipe=input.IndexOf('|');
            if(pipe<0)return ExecuteCore(input);
            string command=input[..pipe].Trim();
            var words=Words(command);
            int start=words.Length>0 && words[0].Equals("do",StringComparison.OrdinalIgnoreCase)?1:0;
            if(words.Length<=start || !"show".StartsWith(words[start],StringComparison.OrdinalIgnoreCase))
                return ExecuteCore(input);
            if(!IsAsa && _mode>=2 && start==0)return "% Use do show from configuration mode.";
            string filter=input[(pipe+1)..].TrimStart();
            int space=filter.IndexOfAny(new[]{' ','\t'});
            string op=space<0?filter:filter[..space];
            var matches=new[]{"include","exclude","begin","section"}.Where(x=>op.Length>0 && x.StartsWith(op,StringComparison.OrdinalIgnoreCase)).ToArray();
            if(matches.Length!=1 || space<0 || string.IsNullOrWhiteSpace(filter[(space+1)..]))
                return "% Use | include, exclude, begin, or section followed by a regular expression.";
            string pattern=filter[(space+1)..].Trim();
            if(pattern=="?")return "  LINE  Case-sensitive regular expression";
            if(pattern.Length>1024)return "% Filter expression is too long.";
            try
            {
                var regex=new Regex(pattern,RegexOptions.CultureInvariant,TimeSpan.FromMilliseconds(100));
                string output=ExecuteCore(command);
                if(output.StartsWith('%'))return output;
                string[] lines=output.Replace("\r","").Split('\n');
                return matches[0] switch
                {
                    "include"=>string.Join("\n",lines.Where(x=>regex.IsMatch(x))),
                    "exclude"=>string.Join("\n",lines.Where(x=>!regex.IsMatch(x))),
                    "begin"=>string.Join("\n",lines.SkipWhile(x=>!regex.IsMatch(x))),
                    _=>SelectConfigSection(output,pattern)
                };
            }
            catch(ArgumentException){return "% Invalid filter regular expression.";}
            catch(RegexMatchTimeoutException){return "% Filter regular expression timed out.";}
        }
        private static string SelectConfigSection(string output,string pattern)
        {
            var regex=new Regex(pattern,RegexOptions.CultureInvariant,TimeSpan.FromMilliseconds(100));
            var result=new List<string>();bool selected=false;
            foreach(string line in output.Replace("\r","").Split('\n'))
            {
                if(line.Length==0 || !char.IsWhiteSpace(line[0]))selected=false;
                if(regex.IsMatch(line))selected=true;
                if(selected)result.Add(line);
            }
            return string.Join("\n",result);
        }
        // Feature serializers contribute fragments. Merge child commands at the first
        // occurrence so selectors, complete configs and exports share one block.
        private static string ConsolidateConfigurationBlocks(string configuration)
        {
            var lines=configuration.Split('\n');
            var blocks=new Dictionary<string,List<string>>(StringComparer.OrdinalIgnoreCase);
            var output=new List<(string Line,bool Block)>();
            char? bannerDelimiter=null;
            for(int i=0;i<lines.Length;i++)
            {
                string line=lines[i];
                if(bannerDelimiter.HasValue)
                {
                    output.Add((line,false));
                    if(line.Contains(bannerDelimiter.Value))bannerDelimiter=null;
                    continue;
                }
                if(line.StartsWith("banner motd ",StringComparison.Ordinal))
                {
                    string text=line[12..];
                    if(text.Length>0 && text.IndexOf(text[0],1)<0)bannerDelimiter=text[0];
                    output.Add((line,false));continue;
                }
                bool block=line.StartsWith("interface ",StringComparison.Ordinal) || line.StartsWith("router ",StringComparison.Ordinal);
                if(!block){output.Add((line,false));continue;}
                if(!blocks.TryGetValue(line,out var children))
                {
                    children=new List<string>();blocks[line]=children;output.Add((line,true));
                }
                while(i+1<lines.Length && lines[i+1].Length>0 && char.IsWhiteSpace(lines[i+1][0]))
                {
                    string child=lines[++i];
                    if(!children.Contains(child,StringComparer.Ordinal))children.Add(child);
                }
            }
            return string.Join("\n",output.SelectMany(x=>x.Block?new[]{x.Line}.Concat(blocks[x.Line]):new[]{x.Line}));
        }
        private string ShowDestinationRoute(string destination, string vrf = "")
        {
            if(!TopologyStaticRouting.ParseIp(destination,out uint address))return "% Invalid IPv4 destination.";
            if(_topology==null)return "% Routing table unavailable without topology.";
            var selected = TopologyStaticRouting.DestinationRoutes(_device, _topology, address, vrf);
            if (selected.Length == 0) return "% Network not in table.";
            var best = selected.MinBy(route => route.Metric)!;
            return "Routing entry for "+TopologyStaticRouting.Format(best.Network)+"/"+System.Numerics.BitOperations.PopCount(best.Mask)+
                $"\n  Distance {best.Distance}, metric {best.Metric}"+
                string.Concat(selected.Select(x=>"\n  "+(x.NextHop==0?"directly connected":"via "+TopologyStaticRouting.Format(x.NextHop))+
                    (x.Port.Length>0?", "+x.Port:"")+(x.NextHopVrf.Length>0?$" (VRF {x.NextHopVrf})":"")+(x.Metric!=best.Metric?$", metric {x.Metric}":"")));
        }
    }
}
