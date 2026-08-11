// SPDX-FileCopyrightText: 2026 AERE Network
// SPDX-License-Identifier: LGPL-3.0-only
//
// AERE QBFT-aware HeaderValidator. It is a real Nethermind HeaderValidator (same
// class the node uses to validate imported headers) with two QBFT adaptations:
//
//   1. ValidateExtraData: QBFT carries a large RLP extraData
//      [vanity, validators, vote, round, committedSeals] (hundreds of bytes),
//      so the Ethereum 32-byte MaximumExtraDataSize cap does not apply. We accept
//      any well-formed QBFT extraData and reject anything that fails to decode.
//
//   2. Seal validation is delegated (by the base class) to the injected
//      ISealValidator = AereQbftSealValidator, which does committed-seal recovery,
//      quorum, and the round-robin proposer check.
//
// The canonical (seal-stripped) block-hash rule is enforced by the base class's
// ValidateHash together with the QBFT-aware BlockHeaderExtensions.CalculateHash
// patch. Every other check (parent linkage, number, gas, EIP-1559 base fee,
// blob-gas, requests, timestamp, ...) runs unchanged from stock Nethermind.

using Nethermind.Blockchain;
using Nethermind.Consensus;
using Nethermind.Consensus.Validators;
using Nethermind.Core;
using Nethermind.Core.Specs;
using Nethermind.Logging;
using Nethermind.Serialization.Rlp;

namespace Nethermind.AerePqc.Consensus;

public sealed class AereQbftHeaderValidator : HeaderValidator
{
    public AereQbftHeaderValidator(
        IBlockTree? blockTree,
        ISealValidator? sealValidator,
        ISpecProvider? specProvider,
        ILogManager? logManager)
        : base(blockTree, sealValidator, specProvider, logManager)
    {
        ILogger log = logManager?.GetClassLogger<AereQbftHeaderValidator>() ?? NullLogger.Instance;
        if (log.IsInfo)
            log.Info("AERE-QBFT HeaderValidator active: validates AERE chain-2800 QBFT headers via the " +
                     "seal-stripped canonical block hash + delegated committed-seal/round-robin seal check. " +
                     "Following/validating client - full QBFT block production is a separate track.");
    }

    protected override bool ValidateExtraData(BlockHeader header, IReleaseSpec spec, bool isUncle, ref string? error)
    {
        // Accept the QBFT extraData regardless of the Ethereum 32-byte cap, but
        // require it to be structurally a QBFT extraData (seal-strippable). A
        // header whose extraData is not valid QBFT is rejected here.
        if (AereQbftHeaderHashing.TryStripSeals(header.ExtraData, out _))
        {
            return true;
        }

        // Fall back to the stock check (covers a genuine sub-32-byte extraData,
        // e.g. a non-QBFT genesis) so this validator stays a strict superset.
        return base.ValidateExtraData(header, spec, isUncle, ref error);
    }

    // AERE runs QBFT with a sub-second (100 ms) block period, so consecutive
    // blocks can carry the SAME second-granular Unix timestamp. The stock
    // Ethereum rule (strictly increasing) would wrongly reject a genuine block;
    // QBFT only requires non-decreasing timestamps, which is what Besu enforces
    // under xblockperiodmilliseconds. Relax to >= parent.
    protected override bool ValidateTimestamp(BlockHeader header, BlockHeader parent, ref string? error)
    {
        if (parent is null) return true;
        if (header.Timestamp >= parent.Timestamp) return true;
        error = "AERE-QBFT: timestamp before parent";
        return false;
    }
}
