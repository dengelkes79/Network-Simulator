using System.Text;

namespace CertExamStudio_V2._0;

public sealed class TopologyMstSettings
{
    public bool Enabled { get; set; }
    public string RegionName { get; set; } = "";
    public int Revision { get; set; }
    public Dictionary<int, int> Vlans { get; set; } = new();
    public Dictionary<int, int> Priorities { get; set; } = new();

    internal bool Matches(TopologyMstSettings other) => other.Enabled && RegionName == other.RegionName &&
        Revision == other.Revision && Vlans.Count == other.Vlans.Count &&
        Vlans.All(entry => other.Vlans.GetValueOrDefault(entry.Key) == entry.Value);

    internal void Append(StringBuilder output)
    {
        if (Enabled) output.Append("\nspanning-tree mode mst");
        if (RegionName.Length > 0 || Revision > 0 || Vlans.Count > 0)
        {
            output.Append("\nspanning-tree mst configuration");
            if (RegionName.Length > 0) output.Append("\n name ").Append(RegionName);
            if (Revision > 0) output.Append("\n revision ").Append(Revision);
            foreach (var group in Vlans.OrderBy(x => x.Key).GroupBy(x => x.Value).OrderBy(x => x.Key))
                output.Append($"\n instance {group.Key} vlan {string.Join(",", group.Select(x => x.Key))}");
            output.Append("\n exit");
        }
        foreach (var item in Priorities.OrderBy(x => x.Key))
            output.Append($"\nspanning-tree mst {item.Key} priority {item.Value}");
    }
}

public sealed partial class TopologyCliEngine
{
    private const int MstConfigMode = 76;
    private TopologyMstSettings? _mstDraft;

    private IEnumerable<string[]> MstGrammar(int mode)
    {
        if (!IsSwitch || IsNxos) yield break;
        string[] commands = mode switch
        {
            1 => ["show spanning-tree mst", "show spanning-tree mst <value>", "show spanning-tree mst configuration"],
            2 => ["spanning-tree mode mst", "spanning-tree mst configuration", "spanning-tree mst <value> priority <value>"],
            MstConfigMode => ["name <name>", "revision <value>", "instance <value> vlan <value>",
                "no instance <value> vlan <value>", "exit", "end", "abort"],
            _ => []
        };
        foreach (string command in commands) yield return command.Split(' ');
    }

    private bool TryMst(string[] tokens, out string output)
    {
        output = "";
        var config = _state.RoutingFeatures.Mst;
        var words = tokens[0] == "do" ? tokens[1..] : tokens;
        if (words is ["show", "spanning-tree", "mst", "configuration"])
        {
            output = $"Name: {config.RegionName}\nRevision: {config.Revision}\n" +
                string.Join("\n", config.Vlans.OrderBy(x => x.Key).GroupBy(x => x.Value).OrderBy(x => x.Key)
                    .Select(g => $"Instance {g.Key}: VLANs {string.Join(",", g.Select(x => x.Key))}"));
            return true;
        }
        if (words is ["show", "spanning-tree", "mst"] or ["show", "spanning-tree", "mst", _])
        {
            int? id = null;
            if (words.Length == 4)
            {
                if (!int.TryParse(words[3], out int parsed) || parsed is < 0 or > 64)
                { output = "% Specify MST instance 0–64."; return true; }
                id = parsed;
            }
            output = TopologySpanningTree.Compute(_topology).ShowMst(_topology, _device, id);
            return true;
        }
        if (_mode == 2 && words is ["spanning-tree", "mode", "mst"])
        {
            config.Enabled = true;
            _state.SpanningTreeRapid = false;
            _state.RoutingFeatures.ExplicitPvstMode = false;
        }
        else if (_mode == 2 && words is ["spanning-tree", "mst", "configuration"])
        {
            _mstDraft = new()
            {
                RegionName = config.RegionName, Revision = config.Revision, Vlans = new(config.Vlans)
            };
            _mode = MstConfigMode;
            return true;
        }
        else if (_mode == 2 && words is ["spanning-tree", "mst", var rawInstance, "priority", var rawPriority])
        {
            if (!int.TryParse(rawInstance, out int id) || id is < 0 or > 64 ||
                !int.TryParse(rawPriority, out int priority) || priority is < 0 or > 61440 || priority % 4096 != 0)
            { output = "% Specify instance 0–64 and priority 0–61440 in increments of 4096."; return true; }
            config.Priorities[id] = priority;
        }
        else if (_mode == MstConfigMode && _mstDraft is { } draft)
        {
            if (words is ["abort"]) { _mstDraft = null; _mode = 2; return true; }
            if (words is ["exit"] or ["end"])
            {
                config.RegionName = draft.RegionName;
                config.Revision = draft.Revision;
                config.Vlans = draft.Vlans;
                _mstDraft = null;
                _mode = words[0] == "end" ? 1 : 2;
            }
            else if (words is ["name", var name] && name.Length <= 32) { draft.RegionName = name; return true; }
            else if (words is ["revision", var rev] && int.TryParse(rev, out int revision) && revision is >= 0 and <= 65535)
            { draft.Revision = revision; return true; }
            else if (words is ["instance", _, "vlan", _] or ["no", "instance", _, "vlan", _])
            {
                if (!int.TryParse(words[^3], out int instance) || instance is < 1 or > 64 ||
                    !TryMstVlans(words[^1], out var vlans))
                { output = "% Specify instance 1–64 and a VLAN list in the range 1–4094."; return true; }
                foreach (int vlan in vlans)
                {
                    if (words[0] != "no") draft.Vlans[vlan] = instance;
                    else if (draft.Vlans.GetValueOrDefault(vlan) == instance) draft.Vlans.Remove(vlan);
                }
                return true;
            }
            else { output = "% Invalid MST configuration."; return true; }
        }
        else return false;
        ConfigurationChanged?.Invoke();
        return true;
    }

    private static bool TryMstVlans(string input, out List<int> vlans)
    {
        vlans = new();
        foreach (string span in input.Split(','))
        {
            var limits = span.Split('-');
            if (limits.Length > 2 || !int.TryParse(limits[0], out int first) || first is < 1 or > 4094 ||
                !int.TryParse(limits[^1], out int last) || last < first || last > 4094)
                return false;
            vlans.AddRange(Enumerable.Range(first, last - first + 1));
        }
        return vlans.Count > 0;
    }
}

