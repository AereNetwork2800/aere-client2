// SPDX-FileCopyrightText: 2026 AERE Network
// SPDX-License-Identifier: LGPL-3.0-only
//
// ISealValidator implementation for AERE chain 2800's Hyperledger Besu QBFT
// (IBFT 2.0 / EEA QBFT) consensus, wired into Nethermind's block/header
// validation seam. HeaderValidator.ValidateSeal() calls ValidateParams(parent,
// header, isUncle); we answer it with the proven AERE QBFT rule:
//
//   * recover each 65-byte committed seal (r||s||v) over the QBFT commit digest;
//   * require >= ceil(2N/3) DISTINCT signers, all in the header's own validator
//     set (read per-block from extraData);
//   * require the proposer (coinbase) to be a validator and the round-robin
//     expected proposer for this height+round (parent-relative).
//
// This is a VALIDATING/FOLLOWING role: it verifies AERE blocks. It is NOT a
// producing validator - it does not propose, sign, or seal, and is not a member
// of the QBFT validator set. Consensus signatures are classical secp256k1 ECDSA;
// nothing here is post-quantum consensus.

using System;
using System.Threading;
using Nethermind.Consensus;
using Nethermind.Core;
using Nethermind.Logging;
using Nethermind.AerePqc.Consensus;
using Nethermind.AerePqc.Qbft;

namespace Nethermind.AerePqc.Consensus;

public sealed class AereQbftSealValidator : ISealValidator
{
    /// <summary>
    /// AERE D-625 (2026-11-12): the most committed seals the seal-only path (<see cref="ValidateSeal"/>) recovers for one header.
    /// Above it, a header whose seal count is still within Quorum(n)..n of its declared list is DEFERRED to the import, which judges
    /// it with the parent (never refused here: a refusal on this path disconnects the peer). 16 keeps today's pre-filter for every
    /// honest set of our chains (the largest is 10, on 2800; 28001 has 5, 28099 has 3) with 60% margin, at most ~0.8 ms native or
    /// ~38 ms managed per header. It is a cost knob, not a consensus rule.
    /// </summary>
    public const int SealOnlyMaxRecoveries = 16;

    private static int _deferLogged;

    private readonly ILogger _logger;

    public AereQbftSealValidator(ILogManager? logManager = null)
    {
        _logger = logManager?.GetClassLogger<AereQbftSealValidator>() ?? NullLogger.Instance;
        if (_logger.IsInfo)
            _logger.Info("AERE-QBFT SealValidator active: verifies AERE chain-2800 QBFT committed seals " +
                         "(ecrecover >= ceil(2N/3) distinct in-set validators) + round-robin proposer. " +
                         "Validating/following role only - not a producing validator; consensus stays classical ECDSA.");
    }

    // Called by HeaderValidator during header/block import. parent is the already
    // known parent header; header is the candidate being validated.
    public bool ValidateParams(BlockHeader parent, BlockHeader header, bool isUncle = false)
    {
        if (isUncle) return false; // QBFT/IBFT2 has no uncles

        try
        {
            QbftBlockHeader qh = NethermindHeaderAdapter.ToQbft(header);
            byte[]? parentProposer = parent?.Beneficiary is null ? null : parent.Beneficiary.Bytes.ToArray();

            QbftValidationResult r = QbftHeaderValidator.Validate(
                qh,
                expectedBlockHash: null,       // hash equality is enforced by HeaderValidator.ValidateHash
                parentProposer: parentProposer,
                // AERE D-403: the list is judged against the set after the parent (Besu's BftValidatorsValidationRule)
                parent: parent is null ? null : NethermindHeaderAdapter.ToQbft(parent));

            if (!r.IsValid && _logger.IsWarn)
                _logger.Warn($"AERE-QBFT seal invalid for block {header.Number}: {r.RejectReason} " +
                             $"(N={r.ValidatorCount}, quorum={r.Quorum}, seals={r.CommittedSealCount})");

            return r.IsValid;
        }
        catch (Exception e)
        {
            if (_logger.IsWarn) _logger.Warn($"AERE-QBFT seal decode failed for block {header.Number}: {e.Message}");
            return false;
        }
    }

    // Seal-only check (no parent context). This is the method the eth FORWARD-HEADER
    // SYNC path calls: Nethermind.Synchronization.Blocks.PowForwardHeaderProvider.
    // ValidateSeals() validates EVERY header in a downloaded batch and, on the first
    // header this returns false for, throws EthSyncException -> ReportBreachOfProtocol
    // (DisconnectReason.ForwardSyncFailed), DISCONNECTING the peer. A from-genesis bulk
    // sync therefore requires two QBFT-specific cases to be handled here; getting either
    // wrong stalls the follower and drops the peer (proven before/after in
    // QBFT-FOLLOWER-SYNC-FIX-2026-07-13.md):
    //
    //   * GENESIS (block 0) is the trust anchor and carries NO QBFT committed seals - its
    //     integrity comes from the genesis-hash / chainspec match (block 1's parentHash
    //     must equal the node's OWN genesis hash, enforced by the block-tree linkage),
    //     exactly as Hyperledger Besu treats it. A from-genesis forward sync anchors the
    //     downloaded batch at block 0, so ValidateSeals runs on genesis; rejecting it for
    //     "zero committed seals / coinbase 0x0 not a validator" wrongly fails the whole
    //     batch and disconnects the peer. Accept it.
    //
    //   * BLOCK 1's parent is genesis, whose coinbase 0x0 is not a validator. With no
    //     parent header available on this seal-only path the round-robin proposer would
    //     otherwise be SKIPPED (block 1's proposer left unvalidated). When the nodes start
    //     skewed so block 1 commits at round>0, the proposer must be computed with the
    //     round INCLUDED. We seed the QBFT missing-proposer round-robin from the genesis
    //     0x0 parent (Besu handleMissingProposer):
    //         expected = validators_sorted[(indexOfNextAbove(0x0) + round) mod N]
    //                  = validators_sorted[round mod N]
    //     so a genuine round>0 block 1 is VALIDATED (not merely skipped) and ACCEPTED.
    //
    // Blocks >= 2 keep the prior seal-only behaviour (round-robin skipped - no parent
    // proposer available here), so the mid-chain and round-0 paths are unchanged.
    //
    // AERE D-625 (2026-11-12): this path is a PRE-FILTER, not the judge. It has no parent, so the validator list it sees is the one
    // the header DECLARES, and a peer could list k invented validators with k valid seals of their keys and have k keys recovered per
    // header, for every header of a forward-sync batch (the independent review of 2026-11-12, on the first form of the D-625 fix). No
    // block enters the tree on this path alone: the forward sync (BlockDownloader) and a gossiped block (SyncServer) both run the full
    // validation WITH the parent (ValidateParams) before import, where the count is bounded by the set after the parent. And Besu has
    // no equivalent path (its BFT rules are attached and run with the parent; its download step runs DETACHED_ONLY). So below H_hdr a
    // header with more than SealOnlyMaxRecoveries seals whose count is within Quorum(n)..n of its declared list is DEFERRED to the
    // import (true, no key recovered) instead of judged here; a count outside that range is refused by QbftHeaderValidator on the
    // count, with no recovery either. For every set of at most SealOnlyMaxRecoveries members nothing changes; this path never refuses
    // a header it admitted before, it only admits (defers) more. From H_hdr no committed seal is recovered at all.
    public bool ValidateSeal(BlockHeader header, bool force)
    {
        try
        {
            // Genesis anchor: no committed seals to check; integrity is the genesis-hash match.
            if (header.Number == 0) return true;

            QbftBlockHeader qh = NethermindHeaderAdapter.ToQbft(header);

            if (!Nethermind.AerePqc.Consensus.Anchor.AerePqHeaderSeal.Active(header.Number))
            {
                QbftExtraData x = QbftExtraData.Decode(qh.ExtraData);
                int c = x.CommittedSeals.Count, nl = x.Validators.Count;
                if (c > SealOnlyMaxRecoveries && c <= nl && c >= QbftHeaderValidator.Quorum(nl))
                {
                    if (Interlocked.Exchange(ref _deferLogged, 1) == 0)
                    {
                        if (_logger.IsInfo)
                            _logger.Info($"AERE-QBFT ValidateSeal deferred block {header.Number} to the import: {c} committed seals above the seal-only cap "
                                         + $"{SealOnlyMaxRecoveries} (declared list {nl}); the import judges it with the parent. Logged once per process [AERE-D625]");
                    }
                    else if (_logger.IsDebug)
                        _logger.Debug($"AERE-QBFT ValidateSeal deferred block {header.Number}: {c} committed seals, declared list {nl} [AERE-D625]");
                    return true;
                }
            }

            // Block 1's parent is always genesis (coinbase 0x0). Seeding parentProposer
            // with the zero address drives QbftHeaderValidator's Besu-exact missing-proposer
            // round-robin (round-aware), so a round>0 block 1 is accepted; null for >= 2.
            byte[]? parentProposer = header.Number == 1 ? new byte[20] : null;

            QbftValidationResult r = QbftHeaderValidator.Validate(qh, null, parentProposer);
            if (!r.IsValid && _logger.IsWarn)
                _logger.Warn($"AERE-QBFT ValidateSeal invalid for block {header.Number}: {r.RejectReason} " +
                             $"(N={r.ValidatorCount}, quorum={r.Quorum}, seals={r.CommittedSealCount}, " +
                             $"quorumMet={r.QuorumMet}, distinct={r.AllSealsDistinctValidators}, proposerInSet={r.ProposerInValidatorSet}, " +
                             $"roundRobin={r.RoundRobinChecked}/{r.RoundRobinProposerOk})");
            return r.IsValid;
        }
        catch (Exception e)
        {
            if (_logger.IsWarn) _logger.Warn($"AERE-QBFT ValidateSeal decode failed for block {header.Number}: {e.Message}");
            return false;
        }
    }
}
