// Independent (Nethermind-compatible, C#/.NET) validator for AERE chain 2800's
// Hyperledger Besu QBFT (IBFT 2.0 / EEA QBFT) block headers.
//
// SCOPE: HEADER VALIDATION ONLY. This proves that a second, independent client
// implementation can cryptographically verify AERE's QBFT chain from block
// headers alone:
//   1. recompute the canonical block hash (seal-stripped, round=0 extraData);
//   2. recover each committed seal's signer, require they are DISTINCT validators
//      in the header's validator set, and that the count meets QBFT quorum
//      ceil(2N/3);
//   3. check the proposer (coinbase) is a validator and matches the round-robin
//      expected proposer for this height+round.
//
// It is NOT a consensus engine: there is no p2p, no PREPARE/COMMIT round state
// machine, and no block proposing. Those are separate, later engine pieces.

using System;
using System.Collections.Generic;
using System.Linq;

namespace Nethermind.AerePqc.Qbft;

public sealed class QbftValidationResult
{
    public byte[] ComputedBlockHash { get; init; } = Array.Empty<byte>();
    public bool BlockHashMatches { get; init; }             // vs an expected/claimed hash
    public bool ProposerInValidatorSet { get; init; }
    public bool RoundRobinChecked { get; init; }
    public bool RoundRobinProposerOk { get; init; }
    public byte[]? ExpectedProposer { get; init; }
    public int ValidatorCount { get; init; }
    public int Quorum { get; init; }
    public int CommittedSealCount { get; init; }
    public bool QuorumMet { get; init; }
    public bool AllSealsDistinctValidators { get; init; }
    public IReadOnlyList<byte[]> RecoveredSigners { get; init; } = Array.Empty<byte[]>();
    public string? RejectReason { get; init; }

    /// <summary>Overall verdict: seals + proposer are consensus-valid.</summary>
    public bool IsValid =>
        ProposerInValidatorSet
        && QuorumMet
        && AllSealsDistinctValidators
        && (!RoundRobinChecked || RoundRobinProposerOk);
}

public static class QbftHeaderValidator
{
    /// <summary>QBFT Byzantine-fault quorum for a validator set of size N: ceil(2N/3).</summary>
    public static int Quorum(int n) => (2 * n + 2) / 3;

    /// <summary>keccak256(rlp(header with committed seals stripped and round set to 0)).</summary>
    public static byte[] ComputeBlockHash(QbftBlockHeader header)
    {
        QbftExtraData extra = QbftExtraData.Decode(header.ExtraData);
        byte[] strippedExtra = extra.EncodeWithoutSeals(Array.Empty<byte>()); // round = 0
        return Keccak256.Hash(header.ToRlp(strippedExtra).Encode());
    }

    /// <summary>keccak256(rlp(header with committed seals stripped, round KEPT)) -
    /// the digest each QBFT committed seal signs.</summary>
    public static byte[] ComputeCommitSealHash(QbftBlockHeader header)
    {
        QbftExtraData extra = QbftExtraData.Decode(header.ExtraData);
        byte[] strippedExtra = extra.EncodeWithoutSeals(extra.RoundBytes); // round kept
        return Keccak256.Hash(header.ToRlp(strippedExtra).Encode());
    }

    /// <summary>
    /// Full header validation. <paramref name="expectedBlockHash"/> is the hash this
    /// header is referenced by (e.g. the child's parentHash, or the RPC-reported
    /// hash); pass null to skip the equality check. <paramref name="parentProposer"/>
    /// is the coinbase of block number-1, required for the round-robin check; pass
    /// null (or a proposer not in the set, i.e. genesis) to skip round-robin.
    /// </summary>
    public static QbftValidationResult Validate(
        QbftBlockHeader header,
        byte[]? expectedBlockHash = null,
        byte[]? parentProposer = null)
    {
        QbftExtraData extra = QbftExtraData.Decode(header.ExtraData);
        var validators = extra.Validators.ToList();
        int n = validators.Count;
        int quorum = Quorum(n);

        byte[] blockHash = ComputeBlockHash(header);
        bool hashOk = expectedBlockHash == null || ByteEq(blockHash, expectedBlockHash);

        // Proposer (coinbase) membership.
        bool proposerInSet = ContainsAddr(validators, header.Beneficiary);

        // Committed-seal recovery.
        byte[] commitDigest = ComputeCommitSealHash(header);
        var recovered = new List<byte[]>();
        var seen = new List<byte[]>();
        bool allDistinctInSet = extra.CommittedSeals.Count > 0;
        foreach (byte[] seal in extra.CommittedSeals)
        {
            byte[]? signer = Secp256k1Recover.RecoverAddress(commitDigest, seal);
            if (signer == null) { allDistinctInSet = false; recovered.Add(Array.Empty<byte>()); continue; }
            recovered.Add(signer);
            if (!ContainsAddr(validators, signer) || ContainsAddr(seen, signer))
                allDistinctInSet = false;
            seen.Add(signer);
        }
        bool quorumMet = seen.Count(sig => ContainsAddr(validators, sig)) >= quorum
                         && allDistinctInSet;

        // Round-robin proposer expectation.
        //
        // QBFT/IBFT 2.0 (Besu ProposerSelector) picks the proposer for block h at
        // round r from the validator set active after the PARENT block, kept SORTED
        // ascending by address. Besu stores validators sorted and every on-chain
        // block h>=1 lists them sorted in extraData, so the decoded order already
        // equals sorted; we sort a defensive copy so the seed is correct regardless
        // of decode order (a no-op for genuine blocks, so mid-chain import is
        // unchanged).
        //
        //   * EXISTING-proposer case (Besu handleWithExistingProposer): the parent's
        //     proposer is still a validator - the normal mid-chain case.
        //         expected = sorted[(indexOf(parent) + r + 1) mod N]
        //
        //   * MISSING-proposer case (Besu handleMissingProposer): the parent's
        //     proposer is NOT in the set. This is exactly the GENESIS-parent case for
        //     block 1 - the genesis coinbase is 0x0, which is never a validator and so
        //     cannot index the round-robin - and also any block right after a validator
        //     is voted out. Besu seeds from the first validator whose address is
        //     strictly greater than the (missing) parent proposer, wrapping to index 0
        //     if none, with NO +1:
        //         expected = sorted[(indexOfNextAbove(parent) + r) mod N]
        //
        // For block 1 the genesis proposer 0x0 is below every real validator, so
        // indexOfNextAbove == 0 and expected = sorted[r mod N]. Reusing the
        // existing-proposer formula here (the naive "seed from the parent" attempt)
        // adds a spurious +1 and yields the WRONG proposer, rejecting the genuine
        // block 1; simply skipping the check leaves block 1's proposer unvalidated.
        // The missing-proposer seed below is the QBFT-correct one and is what lets a
        // full-state client validate + full-sync from genesis.
        bool rrChecked = false, rrOk = false;
        byte[]? expectedProposer = null;
        if (parentProposer != null)
        {
            var sorted = new List<byte[]>(validators);
            sorted.Sort(CompareAddr);

            rrChecked = true;
            int parentIdx = IndexOfAddr(sorted, parentProposer);
            int expectedIdx = parentIdx >= 0
                ? (int)(((parentIdx + 1 + extra.Round) % n + n) % n)          // existing proposer
                : (int)(((IndexOfNextProposer(sorted, parentProposer) + extra.Round) % n + n) % n); // missing proposer (genesis 0x0 / removed)
            expectedProposer = sorted[expectedIdx];
            rrOk = ByteEq(header.Beneficiary, expectedProposer);
        }

        string? reject = null;
        if (!proposerInSet) reject = "proposer (coinbase) not in validator set";
        else if (!allDistinctInSet) reject = "a committed seal did not recover to a distinct in-set validator";
        else if (!quorumMet) reject = $"committed seals below quorum ({seen.Count}/{quorum})";
        else if (rrChecked && !rrOk) reject = "proposer does not match round-robin expectation";
        else if (!hashOk) reject = "computed block hash does not match expected";

        return new QbftValidationResult
        {
            ComputedBlockHash = blockHash,
            BlockHashMatches = hashOk,
            ProposerInValidatorSet = proposerInSet,
            RoundRobinChecked = rrChecked,
            RoundRobinProposerOk = rrOk,
            ExpectedProposer = expectedProposer,
            ValidatorCount = n,
            Quorum = quorum,
            CommittedSealCount = extra.CommittedSeals.Count,
            QuorumMet = quorumMet,
            AllSealsDistinctValidators = allDistinctInSet,
            RecoveredSigners = recovered,
            RejectReason = reject,
        };
    }

    private static bool ByteEq(byte[] a, byte[] b)
    {
        if (a.Length != b.Length) return false;
        for (int i = 0; i < a.Length; i++) if (a[i] != b[i]) return false;
        return true;
    }

    private static bool ContainsAddr(List<byte[]> set, byte[] addr) => IndexOfAddr(set, addr) >= 0;

    private static int IndexOfAddr(List<byte[]> set, byte[] addr)
    {
        for (int i = 0; i < set.Count; i++) if (ByteEq(set[i], addr)) return i;
        return -1;
    }

    /// <summary>Big-endian unsigned comparison of two addresses (equal length in QBFT: 20 bytes).</summary>
    private static int CompareAddr(byte[] a, byte[] b)
    {
        int len = a.Length < b.Length ? a.Length : b.Length;
        for (int i = 0; i < len; i++)
        {
            if (a[i] != b[i]) return a[i] < b[i] ? -1 : 1;
        }
        return a.Length.CompareTo(b.Length);
    }

    /// <summary>
    /// Besu handleMissingProposer seed: index (into the ascending-sorted set) of the
    /// smallest validator whose address is strictly greater than <paramref name="prev"/>;
    /// 0 (wrap) if none is greater. For the genesis parent (prev == 0x0) every real
    /// validator is greater, so this returns 0.
    /// </summary>
    private static int IndexOfNextProposer(List<byte[]> sortedValidators, byte[] prev)
    {
        for (int i = 0; i < sortedValidators.Count; i++)
            if (CompareAddr(sortedValidators[i], prev) > 0) return i;
        return 0;
    }
}
