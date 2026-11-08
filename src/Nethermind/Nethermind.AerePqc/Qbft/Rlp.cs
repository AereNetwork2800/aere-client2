// Minimal, allocation-simple RLP (Recursive Length Prefix) codec, sufficient for
// encoding Ethereum/Besu block headers and decoding QBFT extraData. Byte-faithful:
// decode(x) then encode() reproduces x exactly for well-formed canonical RLP, which
// is asserted against real chain-2800 extraData in the test-suite.

using System;
using System.Collections.Generic;
using System.IO;
using System.Numerics;

namespace Nethermind.AerePqc.Qbft;

public abstract class RlpItem
{
    public abstract void WriteTo(Stream s);

    public byte[] Encode()
    {
        using var ms = new MemoryStream();
        WriteTo(ms);
        return ms.ToArray();
    }

    internal static void WriteLength(Stream s, int length, int offset)
    {
        if (length < 56)
        {
            s.WriteByte((byte)(offset + length));
        }
        else
        {
            byte[] lenBytes = MinimalBytes(length);
            s.WriteByte((byte)(offset + 55 + lenBytes.Length));
            s.Write(lenBytes, 0, lenBytes.Length);
        }
    }

    internal static byte[] MinimalBytes(long value)
    {
        if (value == 0) return Array.Empty<byte>();
        var tmp = new List<byte>();
        while (value > 0) { tmp.Insert(0, (byte)(value & 0xff)); value >>= 8; }
        return tmp.ToArray();
    }
}

/// <summary>An RLP string (byte array leaf).</summary>
public sealed class RlpBytes : RlpItem
{
    public byte[] Value { get; }
    public RlpBytes(byte[] value) => Value = value;

    /// <summary>Encode a non-negative integer as a minimal big-endian RLP scalar.</summary>
    public static RlpBytes Scalar(long value) => new(MinimalBytes(value));

    public static RlpBytes Scalar(BigInteger value)
    {
        if (value.Sign < 0) throw new ArgumentException("negative scalar");
        if (value.IsZero) return new RlpBytes(Array.Empty<byte>());
        byte[] be = value.ToByteArray(isUnsigned: true, isBigEndian: true);
        return new RlpBytes(be);
    }

    public override void WriteTo(Stream s)
    {
        byte[] v = Value;
        if (v.Length == 1 && v[0] < 0x80)
        {
            s.WriteByte(v[0]);
        }
        else
        {
            WriteLength(s, v.Length, 0x80);
            s.Write(v, 0, v.Length);
        }
    }
}

/// <summary>An RLP list of items.</summary>
public sealed class RlpList : RlpItem
{
    public List<RlpItem> Items { get; } = new();
    public RlpList() { }
    public RlpList(IEnumerable<RlpItem> items) => Items.AddRange(items);

    public RlpList Add(RlpItem item) { Items.Add(item); return this; }

    public override void WriteTo(Stream s)
    {
        using var payload = new MemoryStream();
        foreach (RlpItem it in Items) it.WriteTo(payload);
        byte[] p = payload.ToArray();
        WriteLength(s, p.Length, 0xc0);
        s.Write(p, 0, p.Length);
    }
}

public static class Rlp
{
    /// <summary>Decode a single top-level RLP item from <paramref name="data"/>.
    /// AERE D-563 (2026-10-30): CANONICAL RLP only, as the first client's RLP layer reads it: a single byte below 0x80 is its own encoding
    /// (never 0x81 0x0n), a length below 56 is written in the short form, and a long-form length has no leading zero byte. Each other form
    /// is refused with a named reason (AERE-D563-RLP). Until this date the decoder accepted every non-minimal prefix, so one value had many
    /// encodings: a third party could vary the bytes of an honest message with no key, and the variant was relayed, held and re-emitted.</summary>
    public static RlpItem Decode(byte[] data)
    {
        int pos = 0;
        RlpItem item = DecodeItem(data, ref pos);
        if (pos != data.Length)
            throw new FormatException($"trailing RLP bytes: consumed {pos} of {data.Length}");
        return item;
    }

    private static RlpItem DecodeItem(byte[] d, ref int pos)
    {
        if (pos >= d.Length) throw new FormatException("RLP underrun");
        int prefix = d[pos];

        if (prefix < 0x80)
        {
            // single byte, itself
            var b = new byte[] { d[pos] };
            pos += 1;
            return new RlpBytes(b);
        }
        if (prefix < 0xb8)
        {
            int len = prefix - 0x80;
            pos += 1;
            // AERE D-563 (2026-10-30): a single byte below 0x80 is written as itself, never behind a prefix
            if (len == 1 && pos < d.Length && d[pos] < 0x80) throw new FormatException($"AERE-D563-RLP: the single byte 0x{d[pos]:x2} is behind a prefix (0x81); canonical RLP writes it as itself");
            return new RlpBytes(Slice(d, ref pos, len));
        }
        if (prefix < 0xc0)
        {
            int lenOfLen = prefix - 0xb7;
            pos += 1;
            int len = ReadLongFormLength(d, ref pos, lenOfLen, "string");
            return new RlpBytes(Slice(d, ref pos, len));
        }
        if (prefix < 0xf8)
        {
            int len = prefix - 0xc0;
            pos += 1;
            return DecodeListPayload(d, ref pos, len);
        }
        else
        {
            int lenOfLen = prefix - 0xf7;
            pos += 1;
            int len = ReadLongFormLength(d, ref pos, lenOfLen, "list");
            return DecodeListPayload(d, ref pos, len);
        }
    }

    // AERE D-563 (2026-10-30): a long-form length is minimal: no leading zero byte, at least 56 (a shorter one has the short form), and it
    // fits an int (the cast used to turn a huge length negative, and the refusal came from a later array allocation, not from this rule)
    private static int ReadLongFormLength(byte[] d, ref int pos, int lenOfLen, string what)
    {
        if (pos < d.Length && d[pos] == 0) throw new FormatException($"AERE-D563-RLP: the long-form length of an RLP {what} has a leading zero byte");
        long len = ReadLength(d, ref pos, lenOfLen);
        if (len < 56) throw new FormatException($"AERE-D563-RLP: an RLP {what} of {len} bytes is written in the long form; canonical RLP writes a length below 56 in the short form");
        if (len > int.MaxValue) throw new FormatException($"AERE-D563-RLP: an RLP {what} claims {len} bytes");
        return (int)len;
    }

    private static RlpList DecodeListPayload(byte[] d, ref int pos, int len)
    {
        int end = pos + len;
        if (end > d.Length) throw new FormatException("RLP list overrun");
        var list = new RlpList();
        while (pos < end) list.Add(DecodeItem(d, ref pos));
        if (pos != end) throw new FormatException("RLP list mis-sized");
        return list;
    }

    private static long ReadLength(byte[] d, ref int pos, int lenOfLen)
    {
        if (lenOfLen <= 0 || lenOfLen > 8) throw new FormatException("bad RLP length-of-length");
        if (pos + lenOfLen > d.Length) throw new FormatException("RLP length overrun");
        long v = 0;
        for (int i = 0; i < lenOfLen; i++) v = (v << 8) | d[pos + i];
        pos += lenOfLen;
        return v;
    }

    private static byte[] Slice(byte[] d, ref int pos, int len)
    {
        if (pos + len > d.Length) throw new FormatException("RLP slice overrun");
        var b = new byte[len];
        Buffer.BlockCopy(d, pos, b, 0, len);
        pos += len;
        return b;
    }
}
