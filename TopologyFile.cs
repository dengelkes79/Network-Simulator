using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace CertExamStudio_V2._0;

internal static class TopologyFile
{
    internal const string Extension = ".cetopology";
    private const string Format = "CertExamStudio.Topology";
    private const int Version = 1;
    private static readonly JsonSerializerOptions Options = new() { WriteIndented = true };

    private sealed record Document(
        [property: JsonRequired] string Format,
        [property: JsonRequired] int Version,
        [property: JsonRequired] NetworkTopologyData Topology);

    internal static void Export(string path, NetworkTopologyData topology)
    {
        Validate(topology);
        string temporary = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            using (var output = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write))
                JsonSerializer.Serialize(output, new Document(Format, Version, topology), Options);
            File.Move(temporary, path, overwrite: true);
        }
        finally
        {
            File.Delete(temporary);
        }
    }

    internal static NetworkTopologyData Import(string path)
    {
        using var input = File.OpenRead(path);
        var document = JsonSerializer.Deserialize<Document>(input, Options);
        if (document == null || document.Format != Format)
            throw new InvalidDataException("This is not a CertExam Studio topology file.");
        if (document.Version != Version)
            throw new InvalidDataException($"Topology file version {document.Version} is not supported.");
        if (document.Topology == null)
            throw new InvalidDataException("The topology file is missing its topology.");

        var topology = document.Topology;
        Validate(topology);
        foreach (var device in topology.Devices)
        {
            // Require explicit activation of external networking on the destination computer.
            var cloud = device.Cli.Cloud;
            if (device.Kind == "Cloud" && cloud.Mode != "Simulated")
            {
                cloud.Enabled = false;
                cloud.PhysicalAdapter = "";
            }
        }
        return topology;
    }

    internal static void Validate(NetworkTopologyData topology)
    {
        ValidateIds(topology.Devices, device => device.Id, "devices");
        ValidateIds(topology.Links, link => link.Id, "cables");
        ValidateIds(topology.CanvasLabels, label => label.Id, "text labels");
        ValidateIds(topology.DrawingShapes, shape => shape.Id, "drawing shapes");
        ValidateIds(topology.GradingRules, rule => rule.Id, "grading rules");

        foreach (var device in topology.Devices)
        {
            if (string.IsNullOrWhiteSpace(device.Name) || string.IsNullOrWhiteSpace(device.Kind) ||
                device.Cli?.Cloud == null || device.Interfaces == null ||
                device.Interfaces.Any(string.IsNullOrWhiteSpace) ||
                device.Interfaces.Distinct(StringComparer.OrdinalIgnoreCase).Count() != device.Interfaces.Count)
                throw new InvalidDataException($"Invalid device or interface data for {device.Id}.");
        }

        foreach (var link in topology.Links)
        {
            var error = TopologyConnectionRules.Validate(topology, link.FromId, link.FromInterface,
                link.ToId, link.ToInterface, link.Id);
            if (error != null)
                throw new InvalidDataException($"Invalid cable {link.Id}. {error}");
            if (link.SerialDceAtFrom != null && !TopologyConnectionRules.IsSerial(link.FromInterface))
                throw new InvalidDataException($"Invalid cable {link.Id}. DCE and DTE roles require serial ports.");
        }
    }

    private static void ValidateIds<T>(IEnumerable<T>? entries, Func<T, string> id, string label) where T : class
    {
        var ids = new HashSet<string>(StringComparer.Ordinal);
        if (entries == null || entries.Any(entry => entry == null ||
            string.IsNullOrWhiteSpace(id(entry)) || !ids.Add(id(entry))))
            throw new InvalidDataException($"The topology has missing or duplicate {label}.");
    }
}
