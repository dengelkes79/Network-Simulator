using System;
using System.Collections.Generic;
using System.Text.RegularExpressions;

namespace CertExamStudio_V2._0
{
    public sealed partial class TopologyCliEngine
    {
        // Retain these IOS settings for export without changing simulator behavior.
        private static readonly HashSet<string> IosConfigPlatformDefaults = new(StringComparer.OrdinalIgnoreCase)
        {
            "no service timestamps log datetime msec",
            "no service timestamps debug datetime msec",
            "no service password-encryption",
            "service password-encryption",
            "no profinet",
            "no ip cef",
            "no ipv6 cef",
            "ip classless",
            "ip flow-export version 9"
        };

        internal static bool IsIosPlatformCommand(string command) =>
            IosConfigPlatformDefaults.Contains(command) ||
            Regex.IsMatch(command, @"^license udi pid [\w./-]+ sn [\w./-]+$", RegexOptions.IgnoreCase);

        // Replay IOS running-config output through the same CLI path as typed commands.
        internal bool TryPrepareSwitchConfigPaste(string text, out string batch)
        {
            batch = "";
            if (!IsSwitch || IsNxos || AwaitingMotdBanner || AwaitingPassword || AwaitingConfirmation)
                return false;

            var commands = new List<string>();
            bool identified = false;
            bool inStanza = false;
            char? bannerDelimiter = null;
            foreach (string line in text.Replace("\r\n", "\n").Replace('\r', '\n').Split('\n'))
            {
                string command = line.Trim();
                if (bannerDelimiter is char delimiter)
                {
                    commands.Add(line);
                    if (line.Contains(delimiter)) bannerDelimiter = null;
                    continue;
                }

                if (command.Length == 0 || command.StartsWith('!')) continue;
                if (!identified)
                {
                    identified = IsIosConfigHeader(command);
                    if (!identified) return false;
                }

                if (commands.Count == 0 && IsIosConfigHeader(command)) continue;

                if (command.Equals("end", StringComparison.OrdinalIgnoreCase) && !char.IsWhiteSpace(line[0]))
                {
                    if (commands.Count == 0) return false;
                    commands.Add("end");
                    batch = string.Join("\n", commands);
                    return true;
                }
                if (Regex.IsMatch(command, @"^[\w.\-]+[>#]", RegexOptions.IgnoreCase)) return false;

                if (!char.IsWhiteSpace(line[0]))
                {
                    if (inStanza)
                    {
                        commands.Add("end");
                        commands.Add("configure terminal");
                    }
                    inStanza = command.StartsWith("interface ", StringComparison.OrdinalIgnoreCase) ||
                        command.StartsWith("line ", StringComparison.OrdinalIgnoreCase);
                }
                else
                {
                    inStanza = true;
                }

                var banner = Regex.Match(command, @"^banner\s+motd\s+(\S)(.*)$", RegexOptions.IgnoreCase);
                if (banner.Success && !banner.Groups[2].Value.Contains(banner.Groups[1].Value[0]))
                    bannerDelimiter = banner.Groups[1].Value[0];
                commands.Add(command);
            }
            return false;
        }

        private static bool IsIosConfigHeader(string line) =>
            line.Equals("Building configuration...", StringComparison.OrdinalIgnoreCase) ||
            Regex.IsMatch(line, @"^(?:version \d[\w.()\-]*|Current configuration\s*:\s*\d+ bytes|[\w.\-]+#\s*show\s+run(?:ning-config)?)$",
                RegexOptions.IgnoreCase);

        internal IEnumerable<string> BeginSwitchConfigPaste()
        {
            int mode = _mode;
            if (mode == 0) yield return "enable";
            if (mode > 2) yield return "end";
            if (mode != 2) yield return "configure terminal";
        }
    }
}
