using System;
using Nethermind.Core;
using Nethermind.Core.Specs;
using Nethermind.Evm.Precompiles;

namespace Nethermind.AerePqc.Precompiles;

/// <summary>
/// Falcon-1024 verify precompile at 0x0AE2. Fixed gas (FALCON1024_VERIFY_GAS).
/// This precompile is what moves Falcon-1024 from view-only to record-on-chain
/// within the 16,777,216 gas cap.
/// </summary>
public sealed class Falcon1024Precompile : IPrecompile
{
    public static readonly Falcon1024Precompile Instance = new();

    public static Address Address { get; } = new Address(AerePqcPrecompiles.Falcon1024Address);
    public static string Name => "AERE_FALCON1024_VERIFY";

    public long BaseGasCost(IReleaseSpec releaseSpec) => AerePqcGasSchedule.Falcon1024VerifyGas;
    public long DataGasCost(ReadOnlyMemory<byte> inputData, IReleaseSpec releaseSpec) => 0L;

    public Result<byte[]> Run(ReadOnlyMemory<byte> inputData, IReleaseSpec releaseSpec)
        => Result<byte[]>.Success(AerePqcPrecompiles.Falcon1024Verify(inputData.Span));
}
