using System.IO;
using System.Text;

namespace CertExamStudio_V2._0;

internal static class TopologyRingTone
{
    internal static byte[] Create()
    {
        const int sampleRate = 16000;
        const int samples = sampleRate * 4 / 5;
        using var stream = new MemoryStream();
        using var wave = new BinaryWriter(stream, Encoding.ASCII);
        wave.Write("RIFF"u8);
        wave.Write(36 + samples * 2);
        wave.Write("WAVEfmt "u8);
        wave.Write(16);
        wave.Write((short)1);
        wave.Write((short)1);
        wave.Write(sampleRate);
        wave.Write(sampleRate * 2);
        wave.Write((short)2);
        wave.Write((short)16);
        wave.Write("data"u8);
        wave.Write(samples * 2);
        for (int i = 0; i < samples; i++)
        {
            double time = (double)i / sampleRate;
            double fade = Math.Min(1, Math.Min(i, samples - i - 1) / 160.0);
            wave.Write((short)(fade * 5000 * (Math.Sin(2 * Math.PI * 440 * time) + Math.Sin(2 * Math.PI * 480 * time))));
        }
        return stream.ToArray();
    }
}

