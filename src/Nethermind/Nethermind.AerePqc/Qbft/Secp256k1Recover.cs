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
    /// AERE-D489 (2026-10-06): whether 65 bytes are a signature the first client DECODES. Transcribed from its SECPSignature.create,
    /// which every ECDSA signature it reads goes through (a committed seal in a header, the commit seal and the signature of a
    /// consensus message, the claim of a v3 registry row): r and s in 1..n-1 and the last byte, the recovery id, exactly 0 or 1.
    /// Never 27 / 28: that is the transaction convention, and the first client refuses it here. Null = the form holds. The ONE place
    /// this client asks the question: the header decoder asks it of every committed seal, the recovery below of every signature.
    /// </summary>
    public static string? SealFormRefusal(byte[] signature65)
    {
        if (signature65 is null || signature65.Length != 65) return "it is not 65 bytes long";
        int v = signature65[64];
        if (v != 0 && v != 1) return $"the recovery id (last byte) is {v}, not 0 or 1";
        var r = new BigInteger(1, signature65, 0, 32);
        var s = new BigInteger(1, signature65, 32, 32);
        if (r.SignValue <= 0) return "r is zero";
        if (s.SignValue <= 0) return "s is zero";
        if (r.CompareTo(N) >= 0) return "r is not below the group order";
        if (s.CompareTo(N) >= 0) return "s is not below the group order";
        return null;
    }

    /// <summary>
    /// Recover the 20-byte address that produced <paramref name="signature65"/>
    /// (r[32]||s[32]||v[1], v in {0,1}) over the 32-byte digest.
    /// Returns null if the signature is malformed or no point can be recovered.
    /// </summary>
    public static byte[]? RecoverAddress(byte[] digest32, byte[] signature65)
    {
        if (digest32.Length != 32 || signature65.Length != 65) return null;

        // AERE-D489: v is 0 or 1 and nothing else. Until 2026-10-06 this line also took 27 / 28 (v - 27), so a genuine header whose
        // committed seals had their last byte rewritten recovered to the SAME signers and was admitted on the import path under the
        // same block hash, with no key at all, while the first client refuses those bytes at decode time. Every caller of this
        // function reads a signature the first client reads through the same strict decode, so the rule sits here for all of them.
        if (SealFormRefusal(signature65) is not null) return null;
        var r = new BigInteger(1, signature65, 0, 32);
        var s = new BigInteger(1, signature65, 32, 32);
        int recId = signature65[64];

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
