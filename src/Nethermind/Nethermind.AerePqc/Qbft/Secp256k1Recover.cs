// secp256k1 ECDSA public-key recovery (ecrecover) -> 20-byte Ethereum address.
// This is exactly what a Besu/Nethermind node does to turn a 65-byte QBFT committed seal
// (r||s||v, v in {0,1}) into the signing validator's address.
//
// AERE D-479 (2026-11-06): RecoverAddress recovers through the NATIVE libsecp256k1 that Nethermind already ships and already needs
// (Nethermind.Crypto.SecP256k1, runtimes/<rid>/native/libsecp256k1.so; the RLPx handshake of every peer runs its ECDH), after the SAME
// form rule as before (SealFormRefusal, D-489). Until this date it ran SEC1 v2 section 4.1.6 over BouncyCastle's managed curve arithmetic
// (plus an n*R multiplication that proves nothing on a curve of cofactor 1): 1.6-2.4 ms per recovery against ~0.05 ms, and the second
// client recovers ~35-48 signatures per height on 2800 (the envelope of every message at decode, the commit seal of every Commit, the
// committed seals of a header at import), all on the engine's thread: that was the 77-78 ms of PREPARED -> COMMIT on validator 10, against
// 12-28 ms on the Besu validators (consensus-pqc/d479-fereastra-20261106T0623Z/REZULTAT.md). The managed form is kept, unchanged, as
// RecoverAddressManaged, ONLY so that the differential proof (patches/AereD479SecpNativeTests.cs) can ask both for the same answer on
// valid, altered and edge signatures; nothing in the module calls it.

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

    /// <summary>n &gt;&gt; 1, the first client's HALF_CURVE_ORDER (SignatureAlgorithmFactory.getInstance().getHalfCurveOrder()).</summary>
    private static readonly BigInteger HalfN = N.ShiftRight(1);

    /// <summary>
    /// AERE D-563 (2026-10-30): s &lt;= n &gt;&gt; 1 (65 bytes r||s||v; false for any other length), the check of the first client's
    /// SignedData constructor (`signature.getS().compareTo(HALF_CURVE_ORDER) &lt;= 0`, else "Signature is invalid"), which every consensus
    /// message and every message nested in one goes through; QbftCanonical.LowS applies it to an ENVELOPE only (a committed seal in a header
    /// and the commit seal of a Commit are read by the first client without a low-s rule, so they stay under <see cref="SealFormRefusal"/>
    /// alone). Until this date the second client took the high-s twin of any envelope (r, n - s, the recovery id flipped), which recovers to
    /// the same signer, so anyone could vary an honest message with no key.
    /// </summary>
    public static bool IsLowS(byte[] signature65) =>
        signature65 is { Length: 65 } && new BigInteger(1, signature65, 32, 32).CompareTo(HalfN) <= 0;

    /// <summary>
    /// AERE D-563 (2026-10-30): the low-s form of an envelope, (r, n - s, v ^ 1) when s &gt; n &gt;&gt; 1, else the same bytes (a copy). It
    /// recovers to the same signer over the same digest. Used only to RE-EMIT an envelope this client holds in the canonical form; the
    /// decoder refuses a high s instead of normalizing it.
    /// </summary>
    public static byte[] ToLowS(byte[] signature65)
    {
        if (signature65 is not { Length: 65 } || IsLowS(signature65)) return (byte[])signature65.Clone();
        var s = new BigInteger(1, signature65, 32, 32);
        byte[] low = To32(N.Subtract(s));
        byte[] outp = (byte[])signature65.Clone();
        Buffer.BlockCopy(low, 0, outp, 32, 32);
        outp[64] = (byte)(signature65[64] ^ 1);
        return outp;
    }

    /// <summary>
    /// AERE D-479: the form of the recovery, a literal the deployment gates look for in the built Nethermind.AerePqc.dll
    /// (strings -a -e l): a binary without it still recovers through the managed curve arithmetic.
    /// </summary>
    public static readonly string RecoveryForm = "[AERE-D479] secp256k1 recovery through native libsecp256k1, after SealFormRefusal";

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
        // AERE D-479: the rule also keeps the native call inside its contract: the recovery id handed to libsecp256k1 is 0 or 1 (it
        // aborts the process on an id outside 0..3), r and s are below the group order and nonzero, and the digest is 32 bytes.
        if (SealFormRefusal(signature65) is not null) return null;
        // No low-s rule here (D-563): a committed seal in a header and the commit seal of a Commit are read by the first client WITHOUT
        // one, so the high-s twin recovers to the same signer, as it always did; the envelope's low s is QbftCanonical.LowS.
        int recId = signature65[64];
        var pub65 = new byte[65];
        try
        {
            if (!global::Nethermind.Crypto.SecP256k1.RecoverKeyFromCompact(pub65, digest32, signature65.AsSpan(0, 64), recId, false))
                return null;
        }
        catch (Exception)
        {
            return null;   // the same null as any other failure: the callers read null as "no signer", never as a reason to retry
        }
        if (pub65[0] != 0x04) return null;   // the uncompressed form 04 || X || Y, or nothing
        return AddressOfPublicKey(pub65.AsSpan(1, 64).ToArray());
    }

    /// <summary>keccak256(X || Y)[12..32]: the address of a 64-byte uncompressed public key (both forms of the recovery end here).</summary>
    private static byte[] AddressOfPublicKey(byte[] pub64)
    {
        byte[] h = Keccak256.Hash(pub64);
        var addr = new byte[20];
        Buffer.BlockCopy(h, 12, addr, 0, 20);
        return addr;
    }

    /// <summary>
    /// AERE D-479: the recovery as it was until 2026-11-06 (SEC1 v2 4.1.6 over BouncyCastle's managed arithmetic), unchanged, kept ONLY for
    /// the differential proof against the native form above (patches/AereD479SecpNativeTests.cs). Nothing on a consensus path calls it.
    /// </summary>
    public static byte[]? RecoverAddressManaged(byte[] digest32, byte[] signature65)
    {
        // the same two guards as before, written on ONE line (and the recovery id passed inline below) so that the anchors of the plantings
        // of the recovery (consensus-pqc/d412-reparatie/r1b/planteaza-r1b-nm.py sigiliu-v-27-28-admis, patches/d479-planteaza.py) occur
        // exactly once, in the NATIVE form above, which is the one every consensus path runs
        if (digest32.Length != 32 || signature65.Length != 65 || SealFormRefusal(signature65) is not null) return null;
        var r = new BigInteger(1, signature65, 0, 32);
        var s = new BigInteger(1, signature65, 32, 32);

        var e = new BigInteger(1, digest32);

        ECPoint? q = RecoverPoint(r, s, e, signature65[64]);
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
