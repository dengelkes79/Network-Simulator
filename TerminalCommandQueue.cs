using System;
using System.Collections.Generic;
using System.Linq;

namespace CertExamStudio_V2._0
{
    // Pending paste input is separate from visible output while a command runs.
    internal sealed class TerminalCommandQueue
    {
        private readonly LinkedList<(string Line, Func<IEnumerable<string>>? Expand)> _lines = new();
        internal int Count => _lines.Count;
        internal void Clear() => _lines.Clear();
        internal void Enqueue(string line) => _lines.AddLast((line, null));
        internal void EnqueueDeferred(Func<IEnumerable<string>> expand) => _lines.AddLast(("", expand));

        internal bool TryTake(bool commandRunning, out string line)
        {
            line = "";
            if (commandRunning) return false;
            while (_lines.First is { } next)
            {
                _lines.RemoveFirst();
                if (next.Value.Expand == null)
                {
                    line = next.Value.Line;
                    return true;
                }
                foreach (string command in next.Value.Expand().Reverse())
                    _lines.AddFirst((command, null));
            }
            return false;
        }
    }
}
