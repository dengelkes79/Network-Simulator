using System;
using System.Collections.Generic;
using System.Linq;

namespace CertExamStudio_V2._0;

internal sealed class TopologyCloudBoundary
{
    internal TopologyDevice? Cloud;
    internal string Ingress="";
    internal uint Local;
    internal TopologyAccessLists.Packet Original,Wire;
}
