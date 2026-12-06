using System;
using System.Linq;

namespace CertExamStudio_V2._0
{
    // IPv4 representation normalization only; never changes the numerical value of an octet.
    internal static class TopologyIpv4Canonical
    {
        public static bool TryNormalize(string? value, out string normalized)
        {
            normalized = "";
            if (string.IsNullOrWhiteSpace(value)) return false;
            var pieces = value.Split('.');
            if (pieces.Length != 4) return false;
            var bytes = new byte[4];
            for (int i = 0; i < 4; i++)
            {
                var p = pieces[i];
                if (p.Length < 1 || p.Length > 3 || p.Any(c => c < '0' || c > '9') ||
                    !byte.TryParse(p, out bytes[i])) return false;
            }
            normalized = string.Join(".", bytes.Select(b => b.ToString(System.Globalization.CultureInfo.InvariantCulture)));
            return true;
        }
        public static bool Equal(string? left, string? right) =>
            TryNormalize(left, out var a) && TryNormalize(right, out var b) &&
            string.Equals(a, b, StringComparison.Ordinal);
        public static void NormalizeInterface(TopologyCliInterface item)
        {
            if (TryNormalize(item.Address, out var address)) item.Address = address;
            if (TryNormalize(item.Mask, out var mask)) item.Mask = mask;
        }
        public static void NormalizeState(TopologyCliState? state)
        {
            if (state == null) return;
            if (state.Running != null)
                foreach (var config in state.Running.Values) NormalizeInterface(config);
            if (state.Startup != null)
                foreach (var config in state.Startup.Values) NormalizeInterface(config);
            if (TryNormalize(state.DefaultGateway, out var gateway)) state.DefaultGateway = gateway;
            if (TryNormalize(state.StartupDefaultGateway, out var startupGateway)) state.StartupDefaultGateway = startupGateway;
        }
    }
}
