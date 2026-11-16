// Independent (Nethermind-compatible, C#/.NET) validator for AERE chain 2800's
// Hyperledger Besu QBFT (IBFT 2.0 / EEA QBFT) block headers.
//
// SCOPE: HEADER VALIDATION ONLY. This proves that a second, independent client
// implementation can cryptographically verify AERE's QBFT chain from block
// headers alone:
//   1. recompute the canonical block hash (seal-stripped, round=0 extraData);
//   2. recover each committed seal's signer, require they are DISTINCT validators
//      in the header's validator set, and that the count meets QBFT quorum
//      ceil(2N/3); since AERE D-625 (2026-11-12) only behind one gate computed
//      before any key is recovered (number linked to the parent, list = set after
//      the parent, below H_hdr, Quorum(n) <= seal count <= n), stopping at the
//      first seal that is not a distinct in-set validator;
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
        ListOk
        && ProposerInValidatorSet
        && SealsOk
        && (!RoundRobinChecked || RoundRobinProposerOk);

    /// <summary>AERE D-403: the validator list is the set after the parent (checked only when the parent is given; true
    /// otherwise). The SAME value the reject reason is built from, like <see cref="SealsOk"/>.</summary>
    public bool ListOk { get; init; } = true;

    /// <summary>The seal rule in force at the header's height held: below H_hdr a quorum of distinct in-set committed seals,
    /// from H_hdr (AIP-22 stage 5) the proposer's post-quantum seal. The SAME value the reject reason is built from.</summary>
    public bool SealsOk { get; init; }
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
        byte[]? parentProposer = null,
        QbftBlockHeader? parent = null)
    {
        QbftExtraData extra = QbftExtraData.Decode(header.ExtraData);
        // AERE D-403: with the parent known, the list is judged against the set after the parent BEFORE anything is computed on it
        string? listReject = parent is null ? null : ValidatorListRefusal(header, extra, parent);
        var validators = extra.Validators.ToList();
        int n = validators.Count;
        int quorum = Quorum(n);

        byte[] blockHash = ComputeBlockHash(header);
        bool hashOk = expectedBlockHash == null || ByteEq(blockHash, expectedBlockHash);

        // Proposer (coinbase) membership.
        bool proposerInSet = ContainsAddr(validators, header.Beneficiary);

        // Committed-seal recovery, behind ONE gate computed before any key is recovered.
        //
        // AERE D-625 (2026-11-12), the analog of upstream Besu's GHSA-3f7p-mvj9-cw3r (f9e6ca348, ported to our Besu as d620-bscap):
        // QbftExtraData.Decode bounds neither the list nor the committed seals (it checks each seal's FORM only), and until this change
        // every seal was recovered whatever else was wrong with the header. The first form of the fix (239512070) bounded the seal count
        // by n, the length of the list DECLARED IN THE HEADER; the independent review of 2026-11-12 found that this bounds nothing: an
        // attacker lists k invented validators and adds k valid seals of their keys (20 bytes more per seal), and the node recovers k keys
        // (plus quadratic list scans). Besu bounds the RAW seal count by getValidatorsAfterBlock(parent), a set the NODE derives, before
        // any recovery. Here the bound is reached by four conditions, none of them read from the header alone:
        //   * numberReject: with the parent, the header's number must be the parent's plus one (Besu's AncestryValidationRule, the first
        //     rule of its FULL validation). HeaderValidator calls the seal check BEFORE ValidateBlockNumber, and the stage and the set are
        //     read from the DECLARED number, so without this pin a child of a parent above H_hdr whose list was inflated (one validator's
        //     Falcon key and the one-member vote tolerance of ValidatorListRefusal suffice there; Besu has no such tolerance) could declare
        //     a number below H_hdr and have its seals recovered against that inflated list.
        //   * listReject (D-403): a list that is not the set after the parent is refused; its seals are not judged (they decide nothing).
        //     Measured by the review: the D-403 refusal did NOT stop the seal loop, so the k invented members were recovered anyway.
        //   * headerSealStage: from H_hdr (AIP-22 stage 5) the element MUST be empty and AerePqHeaderSeal.Refusal decides without reading
        //     a single seal; Besu refuses there on the count, with no recovery (PqHeaderSealRule). Computed ONCE, also used below.
        //   * countReject: below H_hdr, the two bscap bounds on the RAW count, Quorum(n) <= count <= n, refused on an integer comparison.
        // With the parent the list passed D-403, so n is at most the set after the parent plus one (11 on chain 2800). Without the parent
        // (the seal-only path) n is still the declared list: AereQbftSealValidator.ValidateSeal defers a header with more than
        // SealOnlyMaxRecoveries seals to the import (which judges with the parent) instead of calling this. The loop stops at the first
        // seal that is not a distinct in-set validator: that seal already decides the verdict. No admitted header changes verdict: an
        // admitted header is consecutive, its list is the set after the parent, and it carries Quorum(n)..n seals of distinct members;
        // only RecoveredSigners and the reason text of a header that is refused anyway change.
        string? numberReject = parent is null || header.Number == parent.Number + 1 ? null
            : $"block {header.Number} is not one more than its parent {parent.Number}; its committed seals are not judged [AERE-D625]";
        bool headerSealStage = Nethermind.AerePqc.Consensus.Anchor.AerePqHeaderSeal.Active(header.Number);
        int sealCount = extra.CommittedSeals.Count;
        string? countReject = headerSealStage ? null
            : sealCount > n ? $"more committed seals ({sealCount}) than validators ({n}), refused before any recovery [AERE-D625]"
            : sealCount < quorum ? $"committed seals below quorum ({sealCount}/{quorum}), refused before any recovery [AERE-D625]"
            : null;
        bool recoverSeals = numberReject is null && listReject is null && !headerSealStage && countReject is null;
        byte[] commitDigest = ComputeCommitSealHash(header);
        var recovered = new List<byte[]>();
        var seen = new List<byte[]>();
        bool allDistinctInSet = recoverSeals && sealCount > 0;
        // the gate keeps n * sealCount small (at most 11 * 11 on import, 24 * 16 on the seal-only path), so the linear scans stay cheap
        // and need no hash set (a hash set would allocate in proportion to the attacker's list)
        foreach (byte[] seal in recoverSeals ? extra.CommittedSeals : Array.Empty<byte[]>())
        {
            byte[]? signerRecovered = Secp256k1Recover.RecoverAddress(commitDigest, seal);
            // AIP-22 stage 3: from H_id a committed seal is authored by the id of its signer's v3 row
            byte[]? signer = signerRecovered is null ? null : Nethermind.AerePqc.Consensus.Anchor.AerePqIdentity.Author(signerRecovered, header.Number);
            recovered.Add(signer ?? Array.Empty<byte>());
            // AERE D-625: the first seal that is not a distinct in-set validator decides the verdict, so the recovery stops there
            if (signer is null || !ContainsAddr(validators, signer) || ContainsAddr(seen, signer)) { allDistinctInSet = false; break; }
            seen.Add(signer);
        }
        // every seen signer is a distinct member when allDistinctInSet holds, so the count is the quorum count of the old form
        bool quorumMet = allDistinctInSet && seen.Count >= quorum;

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
            // AERE D-625 (2026-11-12): the missing-proposer seed does not depend on the round, so it is computed ONCE. Inside the D-331
            // loop below it cost O(n) per step, and on import a declared list without the parent's proposer (refused by D-403, but the
            // rotation is still computed for the diagnostic fields) made it O(n * min(round, n)), quadratic in the attacker's list.
            int nextAbove = IndexOfNextProposer(sorted, parentProposer);
            int expectedIdx = parentIdx >= 0
                ? (int)(((parentIdx + 1 + extra.Round) % n + n) % n)          // existing proposer
                : (int)(((nextAbove + extra.Round) % n + n) % n); // missing proposer (genesis 0x0 / removed)
            expectedProposer = sorted[expectedIdx];
            rrOk = ByteEq(header.Beneficiary, expectedProposer);
            // D-331 (2026-09-03, testnet 28001 block 168034): a block PREPARED at an earlier round is RE-PROPOSED
            // unchanged at a later round (Besu re-proposes the locked value; only the round in extraData changes),
            // so its coinbase is the proposer of the round it was BUILT in, not of the round it was committed in.
            // QBFT accepts exactly that. Measured: a block built by the round-0 proposer, committed at round 1,
            // was refused here as "proposer does not match round-robin expectation", the node dropped every peer
            // that served it and stayed behind. The coinbase must match the expected proposer of SOME round
            // r' <= round; a proposer of a LATER round (or a non-proposer) is still refused.
            // the rotation is periodic in n, so rounds 0..min(round, n) - 1 already cover the set; the bound keeps a crafted
            // round of 2^31 from costing 2^31 iterations (adversarial review of D-406, 2026-09-25); the verdict is unchanged
            for (long rr = 0; !rrOk && rr < Math.Min(extra.Round, (long)n); rr++)
            {
                int idx = parentIdx >= 0
                    ? (int)(((parentIdx + 1 + rr) % n + n) % n)
                    : (int)(((nextAbove + rr) % n + n) % n);
                if (ByteEq(header.Beneficiary, sorted[idx])) rrOk = true;
            }
        }

        // AIP-22 stage 5: from H_hdr the committed-seal element MUST be empty and the proposer's post-quantum seal decides;
        // below it the committed seals decide, unchanged. Round-robin and hash are checked the same either way.
        // AERE D-625: a number not linked to the parent decides first (as Besu's AncestryValidationRule, first in its FULL rule list);
        // below H_hdr a count outside Quorum(n)..n and a list refused by D-403 give a reason without any seal judged.
        string? sealReject = numberReject is not null ? numberReject
            : headerSealStage
            // AERE D-406: the proposer of the round in element 3 (the round-robin above, null without the parent's proposer) may
            // seal a block it re-proposed; the beneficiary stays the builder's
            ? Nethermind.AerePqc.Consensus.Anchor.AerePqHeaderSeal.Refusal(header.Number, header.Beneficiary, extra, commitDigest, expectedProposer,
                parentUnknown: parentProposer is null)
            : countReject ?? (listReject is not null ? "committed seals not judged: the validator list is not the set after the parent [AERE-D625]"
            : !allDistinctInSet ? "a committed seal did not recover to a distinct in-set validator"
            : !quorumMet ? $"committed seals below quorum ({seen.Count}/{quorum})" : null);
        string? reject = null;
        if (numberReject is not null) reject = numberReject;
        else if (listReject is not null) reject = listReject;
        else if (!proposerInSet) reject = "proposer (coinbase) not in validator set";
        else if (sealReject is not null) reject = sealReject;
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
            SealsOk = sealReject is null,
            ListOk = listReject is null,
            RecoveredSigners = recovered,
            RejectReason = reject,
        };
    }

    /// <summary>
    /// AERE D-403, the rule Besu applies as BftValidatorsValidationRule: the validator list of a header is the set AFTER its parent,
    /// never a set the header declares for itself. Measured 2026-09-24 (conformance vector 28001-h-id-3080010-self-declared-set):
    /// without this, a header naming ONE invented validator, with that validator's valid committed seal, was admitted on the import
    /// path, while Besu refused it; nothing but the next anchor stopped the tail. The list must be (1) strictly ascending, as Besu
    /// stores it, and (2) the parent's list through <see cref="Nethermind.AerePqc.Consensus.Anchor.AerePqIdentity.SetFor"/> (the
    /// same list, or its sorted ids at exactly H_id). A vote changes Besu's tally only through the block that carries it, so the set
    /// after a parent WITHOUT a vote is exactly the parent's list; after a parent WITH a vote the voted validator may have been added
    /// or dropped (whether the tally reached its threshold is not visible from two headers), so there the list may differ from the
    /// parent's by exactly ONE member. A header that forks off a real parent therefore still lists the real validators (plus or
    /// minus one) and needs a quorum of THEIR seals. Null = the list holds.
    /// </summary>
    public static string? ValidatorListRefusal(QbftBlockHeader header, QbftExtraData extra, QbftBlockHeader parent)
    {
        IReadOnlyList<byte[]> list = extra.Validators;
        for (int i = 1; i < list.Count; i++)
            if (CompareAddr(list[i - 1], list[i]) >= 0)
                return "validators are not sorted in ascending order (the list is the set after the parent, sorted)";
        QbftExtraData pe;
        try { pe = QbftExtraData.Decode(parent.ExtraData); }
        catch (Exception e) { return "the parent's extraData does not decode, so the set after it is unknown: " + e.Message; }
        List<byte[]> expected = new(Nethermind.AerePqc.Consensus.Anchor.AerePqIdentity.SetFor(header.Number, pe.Validators));
        expected.Sort(CompareAddr);
        if (SameList(list, expected)) return null;
        // AERE D-625 (2026-11-12): lists whose lengths differ by more than one differ by more than one member, so the counts below
        // (linear in the declared list, the expected set being small) are skipped for them; same text, same verdict
        if (pe.VoteRecipient is not null && Math.Abs(list.Count - expected.Count) <= 1)
        {
            int onlyHere = list.Count(a => IndexOfAddr(expected, a) < 0);
            int onlyThere = expected.Count(a => !list.Any(b => ByteEq(a, b)));
            if (onlyHere + onlyThere == 1) return null;
        }
        return $"incorrect validators: the list is not the set after the parent (block {parent.Number}"
               + (pe.VoteRecipient is null ? ", which carries no vote" : ", whose vote changes at most one member") + ")";
    }

    private static bool SameList(IReadOnlyList<byte[]> a, List<byte[]> b)
    {
        if (a.Count != b.Count) return false;
        for (int i = 0; i < a.Count; i++) if (!ByteEq(a[i], b[i])) return false;
        return true;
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
