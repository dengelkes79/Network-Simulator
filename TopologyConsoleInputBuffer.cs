using System;
namespace CertExamStudio_V2._0;

internal static class TopologyConsoleInputBuffer
{
    internal static string Pending(string text, int inputStart, bool booting, bool awaitingReturn, bool poweredOn)
        => !poweredOn || booting || awaitingReturn ? "" : text.Substring(Math.Clamp(inputStart,0,text.Length));
}
