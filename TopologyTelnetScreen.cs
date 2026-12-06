using System;
using System.Collections.Generic;
using System.Text;

namespace CertExamStudio_V2._0;

// Bounded plain-text terminal screen. Interpret cursor controls instead of
// appending CR/BS/ANSI redraws to a WPF TextBox as new transcript lines.
internal sealed class TopologyTelnetScreen
{
    internal const int Width = 120, Height = 32;
    private const int HistoryLimit = 2048;
    private readonly List<StringBuilder> _lines = new();
    private readonly StringBuilder _sequence = new();
    private int _row, _column, _savedRow, _savedColumn, _state;
    private bool _wrap;
    private int Top => Math.Max(0, _lines.Count - Height);

    internal TopologyTelnetScreen()
    {
        for (int i = 0; i < Height; i++) _lines.Add(new());
    }

    internal byte[][] Feed(string text)
    {
        var replies = new List<byte[]>();
        foreach (char c in text)
        {
            if (_state == 1)
            {
                _state = c == '[' ? 2 : c == ']' ? 3 : c == '(' || c == ')' ? 5 : 0;
                _sequence.Clear();
                if (c == '7') { _savedRow = _row; _savedColumn = _column; }
                if (c == '8') { _row = Math.Clamp(_savedRow, Top, _lines.Count - 1); _column = _savedColumn; _wrap = false; }
                continue;
            }
            if (_state == 2)
            {
                if (c >= '@' && c <= '~') { Control(c, replies); _state = 0; }
                else if (_sequence.Length < 128) _sequence.Append(c);
                else { _sequence.Clear(); _state = 0; }
                continue;
            }
            if (_state == 3) { if (c == '\a') _state = 0; else if (c == '\x1b') _state = 4; continue; }
            if (_state == 4) { _state = c == '\\' || c == '\a' ? 0 : 3; continue; }
            if (_state == 5) { _state = 0; continue; } // character-set designation
            switch (c)
            {
                case '\x1b': _state = 1; break;
                case '\r': _column = 0; _wrap = false; break;
                case '\n': LineFeed(); break;
                case '\b': _column = Math.Max(0, _column - 1); _wrap = false; break;
                case '\t': _column = Math.Min(Width - 1, (_column / 8 + 1) * 8); _wrap = false; break;
                default: if (c >= ' ' && c != '\x7f') Put(c); break;
            }
        }
        return replies.ToArray();
    }

    private void Put(char c)
    {
        if (_wrap) { _column = 0; LineFeed(); }
        var line = _lines[_row];
        while (line.Length <= _column) line.Append(' ');
        line[_column] = c;
        if (_column == Width - 1) _wrap = true; else _column++;
    }

    private void LineFeed()
    {
        _wrap = false;
        if (_row == _lines.Count - 1)
        {
            _lines.Add(new());
            if (_lines.Count > Height + HistoryLimit)
            { _lines.RemoveAt(0); _row--; _savedRow = Math.Max(0, _savedRow - 1); }
        }
        _row++;
    }

    private void Control(char command, List<byte[]> replies)
    {
        string sequence = _sequence.ToString();
        if (sequence.StartsWith('?') || sequence.StartsWith('>')) return;
        string[] parts = sequence.Split(';');
        int Param(int i, int fallback = 1) => i < parts.Length && int.TryParse(parts[i], out int n) && n > 0 ? Math.Min(n, 10000) : fallback;
        int mode = Param(0, 0);
        switch (command)
        {
            case 'A': _row = Math.Max(Top, _row - Param(0)); break;
            case 'B': _row = Math.Min(_lines.Count - 1, _row + Param(0)); break;
            case 'C': _column = Math.Min(Width - 1, _column + Param(0)); break;
            case 'D': _column = Math.Max(0, _column - Param(0)); break;
            case 'E': _row = Math.Min(_lines.Count - 1, _row + Param(0)); _column = 0; break;
            case 'F': _row = Math.Max(Top, _row - Param(0)); _column = 0; break;
            case 'G': case '`': _column = Math.Clamp(Param(0) - 1, 0, Width - 1); break;
            case 'd': _row = Top + Math.Clamp(Param(0) - 1, 0, Height - 1); break;
            case 'H': case 'f':
                _row = Top + Math.Clamp(Param(0) - 1, 0, Height - 1);
                _column = Math.Clamp(Param(1) - 1, 0, Width - 1); break;
            case 'K': EraseLine(mode); break;
            case 'J':
                if (mode is 2 or 3)
                { for (int i = Top; i < _lines.Count; i++) _lines[i].Clear(); }
                else if (mode == 0)
                { EraseLine(0); for (int i = _row + 1; i < _lines.Count; i++) _lines[i].Clear(); }
                else if (mode == 1)
                { for (int i = Top; i < _row; i++) _lines[i].Clear(); EraseLine(1); }
                break;
            case 'P':
                if (_column < _lines[_row].Length) _lines[_row].Remove(_column, Math.Min(Param(0), _lines[_row].Length - _column));
                break;
            case 'X':
                for (int i = _column; i < Math.Min(_lines[_row].Length, _column + Param(0)); i++) _lines[_row][i] = ' ';
                break;
            case 's': _savedRow = _row; _savedColumn = _column; break;
            case 'u': _row = Math.Clamp(_savedRow, Top, _lines.Count - 1); _column = _savedColumn; break;
            case 'n':
                if (mode == 6) replies.Add(Encoding.ASCII.GetBytes($"\x1b[{_row - Top + 1};{_column + 1}R"));
                break;
            // SGR colors and unsupported modes are consumed, never printed.
        }
        if (command != 'm' && command != 'n') _wrap = false;
    }

    private void EraseLine(int mode)
    {
        var line = _lines[_row];
        if (mode == 0) { if (_column < line.Length) line.Length = _column; }
        else if (mode == 1) { for (int i = 0; i <= _column && i < line.Length; i++) line[i] = ' '; }
        else if (mode == 2) line.Clear();
    }

    internal (string Text, int Caret) Render()
    {
        int end = _lines.Count - 1;
        while (end > _row && _lines[end].Length == 0) end--;
        var result = new StringBuilder(); int caret = 0;
        for (int i = 0; i <= end; i++)
        {
            if (i > 0) result.Append("\r\n");
            if (i == _row) caret = result.Length + Math.Min(_column, _lines[i].Length);
            result.Append(_lines[i]);
        }
        return (result.ToString(), caret);
    }
}
