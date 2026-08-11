using System;
using Nethermind.Core;
using Nethermind.Core.Specs;
using Nethermind.Evm.Precompiles;

namespace Nethermind.AerePqc.Precompiles;

/// <summary>
/// Falcon-512 verify precompile at 0x0AE1. Fixed gas (FALCON512_VERIFY_GAS).
/// Returns a 32-byte word 0x..01 (accept) / 0x..00 (reject or malformed);
/// never faults, matching the on-chain semantics on chain 2800.
/// </summary>
public sealed class Falcon512Precompile : IPrecompile
{
    public static readonly Falcon512Precompile Instance = new();

    public static Address Address { get; } = new Address(AerePqcPrecompiles.Falcon512Address);
    public static string Name => "AERE_FALCON512_VERIFY";

    public long BaseGasCost(IReleaseSpec releaseSpec) => AerePqcGasSchedule.Falcon512VerifyGas;
    public long DataGasCost(ReadOnlyMemory<byte> inputData, IReleaseSpec releaseSpec) => 0L;

    public Result<byte[]> Run(ReadOnlyMemory<byte> inputData, IReleaseSpec releaseSpec)
        => Result<byte[]>.Success(AerePqcPrecompiles.Falcon512Verify(inputData.Span));
}
