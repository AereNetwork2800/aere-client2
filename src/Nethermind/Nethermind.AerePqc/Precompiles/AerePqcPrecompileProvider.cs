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
}
