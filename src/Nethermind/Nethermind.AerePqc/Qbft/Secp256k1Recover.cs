// secp256k1 ECDSA public-key recovery (ecrecover) -> 20-byte Ethereum address.
// Implements SEC1 v2 section 4.1.6 over BouncyCastle's curve arithmetic. This is
// exactly what a Besu/Nethermind node does to turn a 65-byte QBFT committed seal
// (r||s||v, v in {0,1}) into the signing validator's address.

using System;
using Org.BouncyCastle.Asn1.Sec;
using Org.BouncyCastle.Crypto.EC;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Math.EC;

namespace Nethermind.AerePqc.Qbft;

public static class Secp256k1Recover
{
    private static readonly Org.BouncyCastle.Asn1.X9.X9ECParameters Curve =
        SecNamedCurves.GetByName("secp256k1");
    private static readonly ECCurve C = Curve.Curve;
    private static readonly ECPoint G = Curve.G;
    private static readonly BigInteger N = Curve.N;

    /// <summary>
    /// Recover the 20-byte address that produced <paramref name="signature65"/>
    /// (r[32]||s[32]||v[1], v in {0,1} or {27,28}) over the 32-byte digest.
    /// Returns null if the signature is malformed or no point can be recovered.
    /// </summary>
    public static byte[]? RecoverAddress(byte[] digest32, byte[] signature65)
    {
        if (digest32.Length != 32 || signature65.Length != 65) return null;

        var r = new BigInteger(1, signature65, 0, 32);
        var s = new BigInteger(1, signature65, 32, 32);
        int v = signature65[64];
        int recId = v >= 27 ? v - 27 : v; // accept 0/1 (Besu QBFT) or 27/28
        if (recId != 0 && recId != 1) return null;
        if (r.SignValue <= 0 || s.SignValue <= 0 || r.CompareTo(N) >= 0 || s.CompareTo(N) >= 0)
            return null;

        var e = new BigInteger(1, digest32);

        ECPoint? q = RecoverPoint(r, s, e, recId);
        if (q == null) return null;
        q = q.Normalize();
        if (q.IsInfinity) return null;

        byte[] x = To32(q.AffineXCoord.ToBigInteger());
        byte[] y = To32(q.AffineYCoord.ToBigInteger());
        var pub = new byte[64];
        Buffer.BlockCopy(x, 0, pub, 0, 32);
        Buffer.BlockCopy(y, 0, pub, 32, 32);

        byte[] h = Keccak256.Hash(pub);
        var addr = new byte[20];
        Buffer.BlockCopy(h, 12, addr, 0, 20);
        return addr;
    }

    private static ECPoint? RecoverPoint(BigInteger r, BigInteger s, BigInteger e, int recId)
    {
        // x = r (recId high bit unused for v in {0,1})
        BigInteger x = r;
        // Decompress R with the y-parity encoded by recId.
        byte[] xb = To32(x);
        var enc = new byte[33];
        enc[0] = (byte)(0x02 | (recId & 1));
        Buffer.BlockCopy(xb, 0, enc, 1, 32);
        ECPoint bigR;
        try { bigR = C.DecodePoint(enc); }
        catch { return null; }

        if (!bigR.Multiply(N).Normalize().IsInfinity) return null; // n*R must be O

        BigInteger rInv = r.ModInverse(N);
        BigInteger srInv = s.Multiply(rInv).Mod(N);
        BigInteger eNegrInv = e.Negate().Multiply(rInv).Mod(N);
        // Q = (e^-1 term)*G + (s r^-1)*R  ==  r^-1 (sR - eG)
        return ECAlgorithms.SumOfTwoMultiplies(G, eNegrInv, bigR, srInv);
    }

    private static byte[] To32(BigInteger v)
    {
        byte[] raw = v.ToByteArrayUnsigned();
        if (raw.Length == 32) return raw;
        var outp = new byte[32];
        Buffer.BlockCopy(raw, 0, outp, 32 - raw.Length, raw.Length);
        return outp;
    }
}
