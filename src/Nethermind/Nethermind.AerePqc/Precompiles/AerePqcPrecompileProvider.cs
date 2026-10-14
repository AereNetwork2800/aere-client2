// SPDX-FileCopyrightText: 2026 AERE Network
// SPDX-License-Identifier: LGPL-3.0-only
//
// IPrecompileProvider that contributes the five AERE PQC precompiles
// (0x0AE1-0x0AE5) on top of the standard Ethereum band, mirroring how
// OptimismPrecompileProvider swaps in the OP band. Registered in place of
// EthereumPrecompileProvider so a real Nethermind node exposes the SAME native
// precompiles as the AERE Besu 26.4.0 fork on chain 2800.
//
// Execution-layer parity only; this does not make consensus post-quantum.

using System.Collections.Frozen;
using System.Collections.Generic;
using Nethermind.Blockchain;
using Nethermind.Core;
using Nethermind.Evm;
using Nethermind.Evm.CodeAnalysis;
using Nethermind.AerePqc.Precompiles;

namespace Nethermind.AerePqc;

public sealed class AerePqcPrecompileProvider : IPrecompileProvider
{
    private readonly FrozenDictionary<AddressAsKey, CodeInfo> _all;

    public AerePqcPrecompileProvider()
    {
        Dictionary<AddressAsKey, CodeInfo> map = new();
        foreach (KeyValuePair<AddressAsKey, CodeInfo> kv in new EthereumPrecompileProvider().GetPrecompiles())
        {
            map[kv.Key] = kv.Value;
        }

        map[Falcon512Precompile.Address] = new CodeInfo(Falcon512Precompile.Instance);
        map[Falcon1024Precompile.Address] = new CodeInfo(Falcon1024Precompile.Instance);
        map[MlDsa44Precompile.Address] = new CodeInfo(MlDsa44Precompile.Instance);
        map[SlhDsa128sPrecompile.Address] = new CodeInfo(SlhDsa128sPrecompile.Instance);
        map[Shake256Precompile.Address] = new CodeInfo(Shake256Precompile.Instance);

        _all = map.ToFrozenDictionary();
    }

    public FrozenDictionary<AddressAsKey, CodeInfo> GetPrecompiles() => _all;

    /// <summary>The AERE band alone, the contribution to EthereumPrecompileProvider.AereBand.</summary>
    public static IEnumerable<KeyValuePair<AddressAsKey, CodeInfo>> Band() =>
    [
        new(Falcon512Precompile.Address, new CodeInfo(Falcon512Precompile.Instance)),
        new(Falcon1024Precompile.Address, new CodeInfo(Falcon1024Precompile.Instance)),
        new(MlDsa44Precompile.Address, new CodeInfo(MlDsa44Precompile.Instance)),
        new(SlhDsa128sPrecompile.Address, new CodeInfo(SlhDsa128sPrecompile.Instance)),
        new(Shake256Precompile.Address, new CodeInfo(Shake256Precompile.Instance)),
    ];
}

/// <summary>
/// AERE 2026-09-23: registers the band with EthereumPrecompileProvider when this assembly loads (it loads when the container that
/// registers AerePqcPrecompileProvider is built, before any block is processed), so the code repositories the block-access-list
/// executor builds directly also know 0x0AE1-0x0AE5. Measured on testnet 28001 (EIP-7928 at genesis): without it block 3,135,404
/// failed with KeyNotFoundException for 0x...0ae1 in InstructionCall.
/// </summary>
internal static class AerePqcBandRegistration
{
    [System.Runtime.CompilerServices.ModuleInitializer]
    internal static void Register() => EthereumPrecompileProvider.AereBand = AerePqcPrecompileProvider.Band;
}
