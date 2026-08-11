using System;
using Nethermind.Core;
using Nethermind.Core.Specs;
using Nethermind.Evm.Precompiles;

namespace Nethermind.AerePqc.Precompiles;

/// <summary>
/// ML-DSA-44 (FIPS-204 Verify_internal) precompile at 0x0AE3. Fixed gas
/// (MLDSA44_VERIFY_GAS). Moves ML-DSA-44 from view-only to record-on-chain.
/// </summary>
public sealed class MlDsa44Precompile : IPrecompile
{
    public static readonly MlDsa44Precompile Instance = new();

    public static Address Address { get; } = new Address(AerePqcPrecompiles.MlDsa44Address);
    public static string Name => "AERE_MLDSA44_VERIFY";

    public long BaseGasCost(IReleaseSpec releaseSpec) => AerePqcGasSchedule.MlDsa44VerifyGas;
    public long DataGasCost(ReadOnlyMemory<byte> inputData, IReleaseSpec releaseSpec) => 0L;

    public Result<byte[]> Run(ReadOnlyMemory<byte> inputData, IReleaseSpec releaseSpec)
        => Result<byte[]>.Success(AerePqcPrecompiles.MlDsa44Verify(inputData.Span));
}
