// SPDX-License-Identifier: GPL-3.0-or-later
// Format reference: packet-tracer-pkt-format by aacanadaa, revision
// 3edcc65e56a51f381643ccc1a99b63423f0626c1, docs/FORMAT_SPECIFICATION.md.
// See ThirdPartyNotices/PacketTracerFormat.txt.

using System.Buffers.Binary;
using System.IO;
using System.IO.Compression;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Engines;
using Org.BouncyCastle.Crypto.Modes;
using Org.BouncyCastle.Crypto.Parameters;

namespace CertExamStudio_V2._0;

internal static class PacketTracerDecoder
{
    private const int MaxBytes = 32 * 1024 * 1024;

    internal static Stream Decode(string path)
    {
        using var input = File.OpenRead(path);
        if (input.Length is < 6 or > MaxBytes)
            throw new InvalidDataException("Packet Tracer file is too short or exceeds 32 MiB.");
        var raw = new byte[(int)input.Length];
        input.ReadExactly(raw);

        if (raw.Length >= 16)
        {
            try { return Inflate(OpenModern(raw)); }
            catch (InvalidCipherTextException) { /* Legacy files have no authentication tag. */ }
        }

        UndoPayloadMask(raw);
        if (raw[4] != 0x78 || raw[5] is not (0x01 or 0x5e or 0x9c or 0xda))
            throw new InvalidDataException("The file is damaged or uses an unsupported Packet Tracer container.");
        return Inflate(raw, masked: false);
    }

    private static byte[] OpenModern(byte[] raw)
    {
        var authenticated = new byte[raw.Length];
        for (int i = 0; i < raw.Length; i++)
            authenticated[i] = (byte)(raw[raw.Length - 1 - i] ^ unchecked((byte)(raw.Length * (1 - i))));

        var key = new byte[16];
        var nonce = new byte[16];
        Array.Fill(key, (byte)0x89);
        Array.Fill(nonce, (byte)0x10);
        var cipher = new EaxBlockCipher(new TwofishEngine());
        cipher.Init(false, new AeadParameters(new KeyParameter(key), 128, nonce));

        var payload = new byte[cipher.GetOutputSize(authenticated.Length)];
        int written = cipher.ProcessBytes(authenticated, 0, authenticated.Length, payload, 0);
        written += cipher.DoFinal(payload, written);
        if (written != payload.Length)
            throw new InvalidDataException("Packet Tracer container has an invalid payload length.");
        return payload;
    }

    private static void UndoPayloadMask(byte[] payload)
    {
        for (int i = 0; i < payload.Length; i++)
            payload[i] ^= unchecked((byte)(payload.Length - i));
    }

    private static Stream Inflate(byte[] payload, bool masked = true)
    {
        if (payload.Length < 6)
            throw new InvalidDataException("Packet Tracer payload is truncated.");
        if (masked) UndoPayloadMask(payload);
        uint length = BinaryPrimitives.ReadUInt32BigEndian(payload);
        if (length is 0 or > MaxBytes)
            throw new InvalidDataException("Packet Tracer XML is empty or exceeds 32 MiB.");

        using var compressed = new MemoryStream(payload, 4, payload.Length - 4, writable: false);
        using var zlib = new ZLibStream(compressed, CompressionMode.Decompress);
        var xml = new byte[(int)length];
        try { zlib.ReadExactly(xml); }
        catch (EndOfStreamException error)
        { throw new InvalidDataException("Packet Tracer XML is shorter than its declared length.", error); }
        if (zlib.ReadByte() != -1)
            throw new InvalidDataException("Packet Tracer XML exceeds its declared length.");
        return new MemoryStream(xml, writable: false);
    }
}
