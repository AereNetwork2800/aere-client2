// AERE PQC precompile gas schedule.
//
// Source of truth: research/aip-draft-pqc-precompiles.md and
// research/pqc-onchain-verification.md (measured on the Besu 26.4.0 scratch
// fork, chain 28099). These are the MARGINAL gas charged by the precompile
// verify operation, reconciled with the AIP constants:
//
//   FALCON512_VERIFY_GAS   = 40000   (0x0AE1)
//   FALCON1024_VERIFY_GAS  = 75000   (0x0AE2)
//   MLDSA44_VERIFY_GAS     = 55000   (0x0AE3)
//   SLHDSA_128S_VERIFY_GAS = 350000  (0x0AE4)
//   SHAKE256: SHAKE_BASE(60) + SHAKE_WORD(12) * words,
//             words = ceil(len(data)/32) + ceil(outLen/32)   (0x0AE5)
//             (input and output are priced as SEPARATE word counts, matching Besu)
//
// The signature precompiles are FIXED-cost (BaseGasCost = constant,
// DataGasCost = 0), matching RIP-7951's fixed P-256 pricing. SHAKE256 is the
// exception: its work scales with input+output length, priced per 32-byte word
// like the KECCAK256 opcode.

namespace Nethermind.AerePqc;

public static class AerePqcGasSchedule
{
    public const long Falcon512VerifyGas = 40_000;
    public const long Falcon1024VerifyGas = 75_000;
    public const long MlDsa44VerifyGas = 55_000;
    public const long SlhDsa128sVerifyGas = 350_000;

    public const long ShakeBaseGas = 60;
    public const long ShakeWordGas = 12;

    // SHAKE256 output cap (bytes), matching the crypto core.
    public const int Shake256MaxOutLen = 65_536;

    /// <summary>
    /// SHAKE256 per-word data gas: 12 * (ceil(dataLen / 32) + ceil(outLen / 32)), where
    /// outLen is the (capped) requested output length read from the first
    /// 32-byte word of the input. If the input is shorter than the 32-byte
    /// outLen word, ZERO words are counted: the precompile returns empty per the
    /// malformed-input rule and the reference chain (Besu) charges only the flat
    /// base of 60 gas. Do not "restore" a byte count here; it was measured.
    /// </summary>
    public static long Shake256DataGas(System.ReadOnlySpan<byte> input)
    {
        long dataLen;
        long outLen;
        if (input.Length < 32)
        {
            // AERE FIX 2: a short input (no full outLen word) produces NO output and the
            // reference chain (Besu) charges ZERO data words for it, a flat SHAKE256_BASE
            // of 60 gas. Measured by sweeping every length 0..31 against live 0x0AE5 with
            // an in-EVM STATICCALL gas differential calibrated on IDENTITY: all 31
            // non-empty short lengths cost 60, none cost 72. Charging ceil(input.Length/32)
            // here (the previous behaviour) diverges by 12 gas on every such call. Note
            // len(input)==0 is the only short length where both forms agree, which is why
            // this went unnoticed.
            dataLen = 0;
            outLen = 0;
        }
        else
        {
            outLen = ReadCappedOutLen(input.Slice(0, 32));
            dataLen = input.Length - 32;
        }

        // AERE FIX 1: Besu prices the input and the output as SEPARATE word counts, not a
        // combined length (SHAKE256PrecompiledContract.java:70). The two forms differ by
        // exactly one word whenever dataLen%32 and outLen%32 are both non-zero and sum to
        // at most 32. Measured on live 0x0AE5: data=1/out=1 -> 84, data=100/out=33 -> 132.
        // Those fit 60 + 12*(ceil(dataLen/32) + ceil(outLen/32)) and NOT the combined form.
        long words = (dataLen + 31) / 32 + (outLen + 31) / 32; // ceil each, separately
        return ShakeWordGas * words;
    }

    /// <summary>
    /// Reads the 32-byte big-endian outLen word, saturating at the cap. Mirrors
    /// AerePqcPrecompiles.ReadOutLen semantics: any value above the cap is
    /// treated as the cap for the purpose of work/gas.
    /// </summary>
    private static long ReadCappedOutLen(System.ReadOnlySpan<byte> word32)
    {
        for (int i = 0; i < 28; i++)
        {
            if (word32[i] != 0) return Shake256MaxOutLen;
        }
        long v = 0;
        for (int i = 28; i < 32; i++)
        {
            v = (v << 8) | word32[i];
        }
        return v > Shake256MaxOutLen ? Shake256MaxOutLen : v;
    }
}
