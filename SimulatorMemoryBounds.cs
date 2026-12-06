using System;
using System.Collections.Generic;
using System.Linq;

namespace CertExamStudio_V2._0;

internal static class SimulatorMemoryBounds
{
    internal const int ConsoleHighWater = 200_000;
    internal const int ConsoleRetained = 120_000;
    internal const int CommandHistory = 500;
    internal const int DesignerHistory = 50;

    // Remove complete old lines only. The active input (including a multiline paste)
    // must never be cut. High/low water marks avoid copying on every new character.
    internal static int ConsolePrefixToRemove(string text, int inputStart)
    {
        if (text.Length <= ConsoleHighWater) return 0;
        int safeEnd = Math.Clamp(inputStart, 0, text.Length);
        int target = Math.Min(safeEnd, text.Length - ConsoleRetained);
        int newline = target > 0 ? text.LastIndexOf('\n', target - 1, target) : -1;
        return newline + 1;
    }
    internal static void TrimStack<T>(Stack<T> stack, int limit)
    {
        if (stack.Count <= limit) return;
        var recent = stack.Take(limit).ToArray(); stack.Clear();
        for (int i = recent.Length - 1; i >= 0; i--) stack.Push(recent[i]);
    }
}
