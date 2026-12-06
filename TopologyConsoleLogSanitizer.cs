using System.Text.RegularExpressions;

namespace CertExamStudio_V2._0;

internal static class TopologyConsoleLogSanitizer
{
    internal static string Sanitize(string line)
    {
        // BGP communities are routing attributes. Only SNMP community syntax
        // denotes a credential; do not mask match/set/send-community or diagnostics.
        bool credential = Regex.IsMatch(line,
            @"\b(password|secret|key-string|private-key|passphrase)\b|\b(?:radius-server|tacacs-server)\s+host\s+\S+\s+key\b|\bsnmp-server\s+(?:community|host|user)\b",
            RegexOptions.IgnoreCase);
        if (!credential) return line;
        int prompt = line.IndexOf('#');
        if (prompt < 0) prompt = line.IndexOf('>');
        return (prompt >= 0 ? line.Substring(0, prompt + 1) : "[console]") + " [REDACTED: sensitive input]";
    }
}
