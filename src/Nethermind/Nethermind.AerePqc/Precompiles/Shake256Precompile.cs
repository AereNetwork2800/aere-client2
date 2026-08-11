using System;
using Nethermind.Core;
using Nethermind.Core.Specs;
using Nethermind.Evm.Precompiles;

namespace Nethermind.AerePqc.Precompiles;

/// <summary>
/// SHAKE256 (FIPS-202 XOF) precompile at 0x0AE5. Unlike the fixed-cost
/// signature precompiles this one is priced per 32-byte word over
/// (data + output) length: gas = SHAKE_BASE(60) + SHAKE_WORD(12) * words.
/// Returns exactly outLen bytes, or empty for malformed input (len &lt; 32 or
/// outLen == 0).
/// </summary>
public sealed class Shake256Precompile : IPrecompile
{
    public static readonly Shake256Precompile Instance = new();

    public static Address Address { get; } = new Address(AerePqcPrecompiles.Shake256Address);
    public static string Name => "AERE_SHAKE256";

    public long BaseGasCost(IReleaseSpec releaseSpec) => AerePqcGasSchedule.ShakeBaseGas;

    public long DataGasCost(ReadOnlyMemory<byte> inputData, IReleaseSpec releaseSpec)
        => AerePqcGasSchedule.Shake256DataGas(inputData.Span);

    public Result<byte[]> Run(ReadOnlyMemory<byte> inputData, IReleaseSpec releaseSpec)
        => Result<byte[]>.Success(AerePqcPrecompiles.Shake256(inputData.Span));
}
