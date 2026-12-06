namespace CertExamStudio_V2._0;

    public sealed class PbqGradingRule
    {
        public string Id { get; set; } = Guid.NewGuid().ToString("N");
        public string Description { get; set; } = "";
        public string DeviceId { get; set; } = "";
        public string Interface { get; set; } = "";
        // Address, Mask, AdminUp, AccessVlan, Hostname, Description; OspfNeighborFull, EigrpNeighbor, InstalledRoute, Reachable
        public string Property { get; set; } = "Address";
        public string Expected { get; set; } = "";
        public int Points { get; set; } = 5;
    }

