// AERE Network — PQC precompiles, reusable .NET core (Nethermind second client).
//
// Byte-for-byte-identical wire format and return semantics to the AERE Besu
// 26.4.0 fork's five native PQC precompiles (mainnet chain 2800):
//
//   0x0AE1  Falcon-512      verify   -> 32-byte word 0x..01 / 0x..00
//   0x0AE2  Falcon-1024     verify   -> 32-byte word 0x..01 / 0x..00
//   0x0AE3  ML-DSA-44       verify   -> 32-byte word 0x..01 / 0x..00
//   0x0AE4  SLH-DSA-SHA2-128s verify -> 32-byte word 0x..01 / 0x..00
//   0x0AE5  SHAKE256        XOF      -> outLen bytes (FIPS-202), or empty
//
// Crypto is BouncyCastle.Cryptography (Org.BouncyCastle) — the same library
// FAMILY the Besu fork uses in Java, so the underlying Falcon / ML-DSA / SLH-DSA
// primitives produce identical accept/reject decisions. This file only owns the
// consensus-critical INPUT PARSING and OUTPUT ENCODING; it delegates the actual
// verification to BouncyCastle.
//
// WIRE FORMATS (from contracts/pqc/AerePQCAttestation.sol NatSpec):
//   Falcon-512  : input = pk(897, hdr 0x09) || sm
//   Falcon-1024 : input = pk(1793, hdr 0x0A) || sm
//                 sm    = sigLen(uint16 BE) || nonce(40) || message || esig
//                 esig  = (0x20|logn) || compressedSig
//   ML-DSA-44   : input = pk(1312) || sig(2420) || message   (FIPS-204 internal)
//   SLH-DSA-128s: input = pk(32)   || sig(7856) || message   (FIPS-205 internal)
//   SHAKE256    : input = outLen(32 BE, capped 65536) || data
//
// MALFORMED-INPUT SEMANTICS (verified live on 2800):
//   * signature precompiles: ANY malformed / too-short / wrong-length input
//     returns a 32-byte word (0x..00), NEVER empty.
//   * SHAKE256: input < 32 bytes OR outLen == 0 returns EMPTY (0x); otherwise
//     exactly outLen bytes.

using System;
using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Pqc.Crypto.Falcon;

namespace Nethermind.AerePqc;

/// <summary>
/// The five AERE PQC precompiles as pure functions over their raw call input.
/// Each returns the exact bytes the on-chain precompile returns for that input.
/// </summary>
public static class AerePqcPrecompiles
{
    // Canonical mainnet addresses (chain 2800), lowercase, 20-byte hex.
    public const string Falcon512Address = "0x0000000000000000000000000000000000000ae1";
    public const string Falcon1024Address = "0x0000000000000000000000000000000000000ae2";
    public const string MlDsa44Address = "0x0000000000000000000000000000000000000ae3";
    public const string SlhDsa128sAddress = "0x0000000000000000000000000000000000000ae4";
    public const string Shake256Address = "0x0000000000000000000000000000000000000ae5";

    // Fixed lengths.
    private const int Falcon512PkLen = 897;
    private const int Falcon1024PkLen = 1793;
    private const int FalconNonceLen = 40;
    private const int FalconSigLenFieldLen = 2;
    private const int MlDsa44PkLen = 1312;
    private const int MlDsa44SigLen = 2420;
    private const int SlhDsa128sPkLen = 32;
    private const int SlhDsa128sSigLen = 7856;
    private const int Shake256MaxOutLen = 65536;

    /// <summary>The 32-byte word a signature precompile returns on ACCEPT.</summary>
    public static readonly byte[] WordValid = MakeWord(1);

    /// <summary>The 32-byte word a signature precompile returns on REJECT / malformed.</summary>
    public static readonly byte[] WordInvalid = MakeWord(0);

    /// <summary>Empty output (0x).</summary>
    public static readonly byte[] Empty = Array.Empty<byte>();

    private static byte[] MakeWord(byte low)
    {
        byte[] w = new byte[32];
        w[31] = low;
        return w;
    }

    /// <summary>
    /// Dispatch by precompile address (case-insensitive, with or without 0x).
    /// Returns null if the address is not one of the five PQC precompiles.
    /// </summary>
    public static byte[]? Run(string address, ReadOnlySpan<byte> input)
    {
        string a = Normalize(address);
        return a switch
        {
            "0000000000000000000000000000000000000ae1" => Falcon512Verify(input),
            "0000000000000000000000000000000000000ae2" => Falcon1024Verify(input),
            "0000000000000000000000000000000000000ae3" => MlDsa44Verify(input),
            "0000000000000000000000000000000000000ae4" => SlhDsa128sVerify(input),
            "0000000000000000000000000000000000000ae5" => Shake256(input),
            _ => null,
        };
    }

    private static string Normalize(string address)
    {
        string a = address.Trim().ToLowerInvariant();
        if (a.StartsWith("0x")) a = a.Substring(2);
        return a.PadLeft(40, '0');
    }

    // -------------------------------------------------------------------------
    // Falcon-512 / Falcon-1024
    // -------------------------------------------------------------------------

    public static byte[] Falcon512Verify(ReadOnlySpan<byte> input) =>
        FalconVerify(input, Falcon512PkLen, 9, FalconParameters.falcon_512);

    public static byte[] Falcon1024Verify(ReadOnlySpan<byte> input) =>
        FalconVerify(input, Falcon1024PkLen, 10, FalconParameters.falcon_1024);

    // CONSENSUS NOTE (AERE, 2026-07-20). Every guard below is transcribed from the
    // Besu fork's AereFalconSupport.verify, which is the reference BY DEFINITION:
    // Besu produced every block of chain 2800, so its accept/reject decision IS
    // the consensus rule even where the choice looks arbitrary. Three guards were
    // previously missing here and each one is a CHAIN SPLIT:
    //
    //   pk[0]   == logn         (Besu AereFalconSupport.java:62-64)
    //   esig[0] == 0x20 + logn  (Besu AereFalconSupport.java:74-76)
    //   sigLen  >= 2            (Besu AereFalconSupport.java:66)
    //
    // The first two are the dangerous ones: BouncyCastle never looks at either
    // header byte (it is handed pk[1..] and a rebuilt 0x30|logn signature), so
    // without these checks a ONE-BYTE tamper of a valid signature is ACCEPTED
    // here and REJECTED by Besu. Measured against live 0x0AE1/0x0AE2: 14 corpus
    // entries flipped 0x..01 vs 0x..00. Do not "simplify" these away: they look
    // redundant precisely because the bytes are otherwise unused.
    private static byte[] FalconVerify(ReadOnlySpan<byte> input, int pkLen, int logn, FalconParameters parameters)
    {
        try
        {
            // input = pk || sm ; sm = sigLen(2 BE) || nonce(40) || message || esig
            if (input.Length <= pkLen) return WordInvalid;

            ReadOnlySpan<byte> pk = input.Slice(0, pkLen);
            ReadOnlySpan<byte> sm = input.Slice(pkLen);

            // Besu: sm.length < 2 + NONCE_LEN + 2  (i.e. < 44). NOT +1: the
            // minimum esig is 2 bytes because Besu also requires sigLen >= 2.
            if (pk.Length < 2 || sm.Length < FalconSigLenFieldLen + FalconNonceLen + 2) return WordInvalid;

            // The public-key packing header must name the parameter set.
            if (pk[0] != (byte)logn) return WordInvalid;

            int sigLen = (sm[0] << 8) | sm[1]; // esig length (includes the 1-byte header)
            int headerAndNonce = FalconSigLenFieldLen + FalconNonceLen;
            // esig occupies the trailing sigLen bytes; message is what sits between.
            if (sigLen < 2 || sigLen > sm.Length - headerAndNonce) return WordInvalid;

            ReadOnlySpan<byte> nonce = sm.Slice(FalconSigLenFieldLen, FalconNonceLen);
            int msgLen = sm.Length - headerAndNonce - sigLen;
            if (msgLen < 0) return WordInvalid;
            ReadOnlySpan<byte> message = sm.Slice(headerAndNonce, msgLen);
            ReadOnlySpan<byte> esig = sm.Slice(sm.Length - sigLen); // (0x20|logn) || compressedSig

            // The signature encoding header must also name the parameter set.
            if (esig[0] != (byte)(0x20 + logn)) return WordInvalid;

            ReadOnlySpan<byte> compressed = esig.Slice(1);

            // BouncyCastle FalconPublicKeyParameters takes h WITHOUT the 1-byte
            // packing header; the precompile's pk carries it, so strip pk[0].
            byte[] h = pk.Slice(1).ToArray();
            var pub = new FalconPublicKeyParameters(parameters, h);

            // BouncyCastle FalconSigner.VerifySignature expects the detached form
            //   (0x30|logn) || nonce(40) || compressedSig
            // The AERE esig header is (0x20|logn); rebuild the BC-detached blob.
            byte[] bcSig = new byte[1 + FalconNonceLen + compressed.Length];
            // Besu writes (0x30 + logn); for logn 9 and 10 that equals (0x30 | logn),
            // but use the reference's arithmetic form so the two cannot drift apart.
            bcSig[0] = (byte)(0x30 + logn);
            nonce.CopyTo(bcSig.AsSpan(1));
            compressed.CopyTo(bcSig.AsSpan(1 + FalconNonceLen));

            var signer = new FalconSigner();
            signer.Init(false, pub);
            bool ok = signer.VerifySignature(message.ToArray(), bcSig);
            return ok ? WordValid : WordInvalid;
        }
        catch
        {
            // Consensus rule: signature precompiles never fault — reject instead.
            return WordInvalid;
        }
    }

    // -------------------------------------------------------------------------
    // ML-DSA-44  (FIPS-204 Verify_internal, Algorithm 8, no domain prefix)
    // -------------------------------------------------------------------------

    public static byte[] MlDsa44Verify(ReadOnlySpan<byte> input)
    {
        try
        {
            if (input.Length < MlDsa44PkLen + MlDsa44SigLen) return WordInvalid;

            byte[] pk = input.Slice(0, MlDsa44PkLen).ToArray();
            byte[] sig = input.Slice(MlDsa44PkLen, MlDsa44SigLen).ToArray();
            byte[] msg = input.Slice(MlDsa44PkLen + MlDsa44SigLen).ToArray();

            var pub = MLDsaPublicKeyParameters.FromEncoding(MLDsaParameters.ml_dsa_44, pk);
            bool ok = BouncyCastleInternal.MlDsaVerifyInternal(pub, msg, sig);
            return ok ? WordValid : WordInvalid;
        }
        catch
        {
            return WordInvalid;
        }
    }

    // -------------------------------------------------------------------------
    // SLH-DSA-SHA2-128s  (FIPS-205 slh_verify_internal, Algorithm 20)
    // -------------------------------------------------------------------------

    public static byte[] SlhDsa128sVerify(ReadOnlySpan<byte> input)
    {
        try
        {
            if (input.Length < SlhDsa128sPkLen + SlhDsa128sSigLen) return WordInvalid;

            byte[] pk = input.Slice(0, SlhDsa128sPkLen).ToArray();
            byte[] sig = input.Slice(SlhDsa128sPkLen, SlhDsa128sSigLen).ToArray();
            byte[] msg = input.Slice(SlhDsa128sPkLen + SlhDsa128sSigLen).ToArray();

            var pub = SlhDsaPublicKeyParameters.FromEncoding(SlhDsaParameters.slh_dsa_sha2_128s, pk);
            bool ok = BouncyCastleInternal.SlhDsaVerifyInternal(pub, msg, sig);
            return ok ? WordValid : WordInvalid;
        }
        catch
        {
            return WordInvalid;
        }
    }

    // -------------------------------------------------------------------------
    // SHAKE256 (FIPS-202 XOF)
    // -------------------------------------------------------------------------

    public static byte[] Shake256(ReadOnlySpan<byte> input)
    {
        // Needs a full 32-byte outLen word, else EMPTY.
        if (input.Length < 32) return Empty;

        // outLen is a 32-byte big-endian word, capped at 65536.
        long outLen = ReadOutLen(input.Slice(0, 32));
        if (outLen == 0) return Empty;
        if (outLen > Shake256MaxOutLen) outLen = Shake256MaxOutLen;

        ReadOnlySpan<byte> data = input.Slice(32);
        var digest = new ShakeDigest(256);
        if (!data.IsEmpty) digest.BlockUpdate(data.ToArray(), 0, data.Length);

        byte[] output = new byte[outLen];
        digest.OutputFinal(output, 0, output.Length); // XOF squeeze of exactly outLen bytes
        return output;
    }

    // Read a 32-byte big-endian length, saturating at (Shake256MaxOutLen+1) so a
    // huge value can never overflow but is still recognised as "> cap".
    private static long ReadOutLen(ReadOnlySpan<byte> word32)
    {
        // If any high byte (above the low 4) is set, it is far above the cap.
        for (int i = 0; i < 28; i++)
        {
            if (word32[i] != 0) return Shake256MaxOutLen + 1;
        }
        long v = 0;
        for (int i = 28; i < 32; i++)
        {
            v = (v << 8) | word32[i];
        }
        return v;
    }
}
