using System;
using Nethermind.Core;
using Nethermind.Core.Specs;
using Nethermind.Evm.Precompiles;

namespace Nethermind.AerePqc.Precompiles;

/// <summary>
/// SLH-DSA-SHA2-128s (FIPS-205 slh_verify_internal) precompile at 0x0AE4. Fixed
/// gas (SLHDSA_128S_VERIFY_GAS); larger than the lattice precompiles because
/// verification is dominated by thousands of SHA-256/tweakable-hash calls.
/// </summary>
public sealed class SlhDsa128sPrecompile : IPrecompile
{
    public static readonly SlhDsa128sPrecompile Instance = new();

    public static Address Address { get; } = new Address(AerePqcPrecompiles.SlhDsa128sAddress);
    public static string Name => "AERE_SLHDSA128S_VERIFY";

    public long BaseGasCost(IReleaseSpec releaseSpec) => AerePqcGasSchedule.SlhDsa128sVerifyGas;
    public long DataGasCost(ReadOnlyMemory<byte> inputData, IReleaseSpec releaseSpec) => 0L;

    public Result<byte[]> Run(ReadOnlyMemory<byte> inputData, IReleaseSpec releaseSpec)
        => Result<byte[]>.Success(AerePqcPrecompiles.SlhDsa128sVerify(inputData.Span));
}
