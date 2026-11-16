// SPDX-FileCopyrightText: 2026 AERE Network
// SPDX-License-Identifier: LGPL-3.0-only
//
// AERE QBFT-aware HeaderValidator. It is a real Nethermind HeaderValidator (same
// class the node uses to validate imported headers) with three QBFT adaptations:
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
//   3. AERE PQ ANCHOR (G7, 2026-08-28): at an anchor height the header must carry a valid
//      post-quantum certificate. Until today this client could only TOLERATE certificates, so
//      the chain's headline property had exactly one implementation checking it. The check runs
//      AFTER every stock check, on a header the base class already accepted, so it can only ever
//      REMOVE headers - it can never make this validator accept something stock Nethermind
//      refuses.
//
//      ARMED ONLY WHEN FULLY CONFIGURED, and the difference is loud: without a registry and a
//      schedule the rule stays unarmed, the node says so once at startup, and headers pass
//      exactly as before. A verifier that silently degrades to a pass is worse than none,
//      because it also removes the reason to look for one.
//
// The canonical (seal-stripped) block-hash rule is enforced by the base class's
// ValidateHash together with the QBFT-aware BlockHeaderExtensions.CalculateHash
// patch. Every other check (parent linkage, number, gas, EIP-1559 base fee,
// blob-gas, requests, timestamp, ...) runs unchanged from stock Nethermind.

using System;
using System.Collections.Generic;
using System.Numerics;
using Nethermind.AerePqc.Consensus.Anchor;
using Nethermind.AerePqc.Qbft;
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
    private readonly ILogger _log;
    private readonly PqAnchorRule _anchorRule;

    /// <summary>AERE 1(b), PROBE SEAM (review of step 6): the anchor rule this validator built, so a probe can read the configuration it
    /// judges with (the emergency ceiling, H_r). Never read by the validator itself.</summary>
    public PqAnchorRule AnchorRuleForProbe => _anchorRule;

    public AereQbftHeaderValidator(
        IBlockTree? blockTree,
        ISealValidator? sealValidator,
        ISpecProvider? specProvider,
        ILogManager? logManager)
        : base(blockTree, sealValidator, specProvider, logManager)
    {
        _log = logManager?.GetClassLogger<AereQbftHeaderValidator>() ?? NullLogger.Instance;
        if (_log.IsInfo)
            _log.Info("AERE-QBFT HeaderValidator active: validates AERE chain-2800 QBFT headers via the " +
                      "seal-stripped canonical block hash + delegated committed-seal/round-robin seal check. " +
                      "Following/validating client - full QBFT block production is a separate track.");

        // AERE 1(b), D-470 (2026-10-02): the commit-round configuration through the ONE reader (AERE_PQ_CHAIN_ID, AERE_PQ_ANCHOR_BLOCK,
        // AERE_PQ_COMMIT_ROUND_BLOCK), handed to the anchor rule; and the guards of section 2.3 at STARTUP, outside the rule's own
        // fail-closed catch (lesson D-334: a configuration refused at the first use stops the chain, refused at startup it stops a node)
        AereCommitRoundConfig roundCfg = AereCommitRoundConfig.FromEnvironment();
        long genesisChainId = (long)(specProvider?.ChainId ?? 0);
        // pas 11 (nm-consens-04): an armed anchor without an explicit chain id refuses (CONF-01), and ROUND-03 below judges the chain id
        // on every armed anchor, with or without H_r
        if (roundCfg.ChainIdRefusal() is { } conf01) throw new AereCommitRoundException(conf01);
        _anchorRule = BuildAnchorRule(specProvider?.ChainId ?? 0, _log, roundCfg);
        if (roundCfg.Round01Refusal(_anchorRule.Config) is { } round01) throw new AereCommitRoundException(round01);
        if (roundCfg.Round02Refusal(ConfiguredFinalityBlock()) is { } round02) throw new AereCommitRoundException(round02);
        if (roundCfg.Round03Refusal(genesisChainId) is { } round03) throw new AereCommitRoundException(round03);
        // AERE E08 (2026-11-08, AERE-PQC-E-06): H_e on a binary that lacks a package of stage E it depends on refuses to START, judged on the
        // GENESIS chain id (the rehearsal dispensation is honoured on 28099 only, with an ERROR line at every start)
        AerePqEcdsaFree.GuardBinaryAtStartup(genesisChainId, s => { if (_log.IsError) _log.Error(s); });
        if (_log.IsInfo) _log.Info(roundCfg.StartupLine());
        if (roundCfg.BrakeLine() is { } brake && _log.IsWarn) _log.Warn(brake);   // pas 11: the brake, H_r ignored, the guards inert
        if (roundCfg.Round02ConfirmationLine(ConfiguredFinalityBlock()) is { } confirmed && _log.IsWarn) _log.Warn(confirmed);
        // AIP-22 stage 4: the checkpoint (AERE_PQ_CHECKPOINT); a malformed value throws here, at load, not on the import path
        _checkpoint = AereCheckpoint.FromEnvironment();
        if (_checkpoint.Count > 0 && _log.IsInfo)
            _log.Info($"AERE PQ CHECKPOINT: {_checkpoint.Count} checkpoint(s) configured; a header at such a height with another hash is REFUSED.");
    }

    private readonly AereCheckpoint _checkpoint;

    /// <summary>AERE 1(b): H_fin as configured (installed by the engine, or AERE_PQ_FINALITY_BLOCK while it is not); a value that is not a
    /// height is left to AERE-PQC-FIN-01, which refuses it where H_fin is installed.</summary>
    private static long ConfiguredFinalityBlock()
    {
        if (AerePqFinality.FinalityBlock != AerePqIdentity.Never) return AerePqFinality.FinalityBlock;
        string? v = Environment.GetEnvironmentVariable(AerePqFinality.EnvVar);
        return long.TryParse(v?.Trim(), out long h) && h >= 0 ? h : AerePqIdentity.Never;
    }

    /// <summary>
    /// Build the anchor rule from this node's environment, in the same shape the fleet's own
    /// options take. Anything missing leaves the rule unarmed AND SAYS SO.
    ///
    ///   AERE_PQ_ANCHOR_BLOCK      first height that must carry a certificate
    ///   AERE_PQ_ANCHOR_INTERVAL   one certificate every this many blocks (default 1)
    ///   AERE_PQ_ANCHOR_INTERVAL_SCHEDULE  "h:interval,...": from h the interval changes (D-336); multiples of the base, on the new grid
    ///   AERE_PQ_ANCHOR_MIN_SEALS  staged thresholds, "h:k,h:k" - the fleet's own syntax
    ///   AERE_PQ_REGISTRY          path to the address-bound Falcon manifest
    /// </summary>
    private static PqAnchorRule BuildAnchorRule(ulong chainId, ILogger log, AereCommitRoundConfig roundCfg)
    {
        string? blockSpec = Environment.GetEnvironmentVariable("AERE_PQ_ANCHOR_BLOCK");
        string? scheduleSpec = Environment.GetEnvironmentVariable("AERE_PQ_ANCHOR_MIN_SEALS");
        string? registryPath = Environment.GetEnvironmentVariable("AERE_PQ_REGISTRY");
        string? intervalSpec = Environment.GetEnvironmentVariable("AERE_PQ_ANCHOR_INTERVAL");

        if (string.IsNullOrWhiteSpace(blockSpec) && string.IsNullOrWhiteSpace(registryPath))
        {
            if (log.IsInfo)
                log.Info("AERE PQ ANCHOR: not configured on this node (no AERE_PQ_ANCHOR_BLOCK / " +
                         "AERE_PQ_REGISTRY). Anchor certificates are TOLERATED, not checked - this node " +
                         "cannot judge them, which is not the same as judging them good.");
            return new PqAnchorRule(null, null, (long)chainId, null, roundCfg);
        }

        try
        {
            if (!long.TryParse(blockSpec?.Trim(), out long anchorBlock))
                throw new FormatException($"AERE_PQ_ANCHOR_BLOCK='{blockSpec}' is not a height");

            long interval = 1;
            if (!string.IsNullOrWhiteSpace(intervalSpec) && !long.TryParse(intervalSpec.Trim(), out interval))
                throw new FormatException($"AERE_PQ_ANCHOR_INTERVAL='{intervalSpec}' is not a number");

            IReadOnlyDictionary<long, int>? schedule = PqAnchorConfig.ParseSchedule(scheduleSpec);
            if (schedule is null)
                throw new FormatException($"AERE_PQ_ANCHOR_MIN_SEALS='{scheduleSpec}' does not parse");

            // D-081: a ROTATION SCHEDULE when one is configured, otherwise the single registry.
            // AERE_PQ_REGISTRY_SCHEDULE takes "h1=path1,h2=path2", one manifest per epoch.
            // D-470 (2026-10-01): read through the ONE place the finalized tags' certified decision reads them too
            AereFalconRegistrySchedule registries = AereFalconRegistrySchedule.FromEnvironment()
                ?? throw new FormatException($"AERE_PQ_REGISTRY='{registryPath}' does not exist");

            string? v2Spec = Environment.GetEnvironmentVariable("AERE_PQ_ANCHOR_V2_BLOCK");
            long v2Block = -1;
            if (!string.IsNullOrWhiteSpace(v2Spec) && (!long.TryParse(v2Spec.Trim(), out v2Block) || v2Block < 0))
                throw new FormatException($"AERE_PQ_ANCHOR_V2_BLOCK='{v2Spec}' is not a height");
            // the scheme schedule is refused WHOLE on any defect (HybridSchemeSchedule.Parse throws)
            HybridSchemeSchedule? schemeSchedule =
                HybridSchemeSchedule.Parse(Environment.GetEnvironmentVariable("AERE_PQ_SCHEME_SCHEDULE"));
            // D-336: the interval schedule is a consensus parameter like the anchor height; refused whole on any defect
            IReadOnlyDictionary<long, long>? intervalSchedule =
                PqAnchorConfig.ParseIntervalSchedule(Environment.GetEnvironmentVariable("AERE_PQ_ANCHOR_INTERVAL_SCHEDULE"));
            // AERE 1(b): the emergency ceiling from the ONE reader (review of step 6): K_eff = min(scheduled, ceiling), as the first client
            var config = new PqAnchorConfig(anchorBlock, interval, schedule, v2Block, intervalSchedule, roundCfg.MinSealsCeiling);
            // pas 11 (nm-consens-01, 2026-10-09): under the brake the rule built here judges NO anchor (PqAnchorRule: "is not judged (the
            // anchor brake ... is set)"), so the startup says that, not "ARMED ... is now REFUSED". Until this date a braked node wrote the
            // ARMED line right above the brake line, the opposite of what it does, at the one moment an operator reads the journal to
            // see whether the brake took.
            if (log.IsInfo)
                log.Info(roundCfg.AnchorDisabled
                    ? $"AERE PQ ANCHOR: configured on this node (from height {anchorBlock} every {interval} block(s), chainId {chainId}) " +
                      $"but NOT judged: the emergency brake {AereCommitRoundConfig.EnvAnchorDisable} is set, so anchor certificates are " +
                      "TOLERATED, not checked, until the brake is removed on this node"
                    : $"AERE PQ ANCHOR: ARMED on this node - certificates required from height {anchorBlock} " +
                      $"every {interval} block(s), key sets bound at [{string.Join(", ", registries.Heights)}], " +
                      $"chainId {chainId}. A header at an anchor height without a valid certificate is now REFUSED." +
                      (v2Block >= 0 ? $" Scheme-tagged (v2) certificates required from {v2Block}" +
                          (schemeSchedule is null ? " (no scheme schedule: Falcon only)." : $" under schedule {schemeSchedule}.") : ""));
            return new PqAnchorRule(config, registries, (long)chainId, schemeSchedule, roundCfg);
        }
        catch (Exception e)
        {
            // FAIL CLOSED ON THE CONFIGURATION, not on the headers: a node told to check anchors
            // but unable to build the rule must not quietly follow the chain as if nothing had
            // been asked of it. It refuses to arm and says exactly why, which is what makes the
            // difference visible instead of silent.
            log.Error($"AERE PQ ANCHOR: REFUSING TO ARM - {e.Message}. This node will NOT check anchor " +
                      "certificates. Fix the configuration or remove it; a half-configured anchor check is " +
                      "indistinguishable from none, which is exactly what this message exists to make loud.");
            return new PqAnchorRule(null, null, (long)chainId, null, roundCfg);
        }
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

    /// <summary>
    /// Every stock check first; the anchor check only ever removes headers the base class accepted.
    /// </summary>
    protected override bool Validate<TOrphaned>(BlockHeader header, BlockHeader? parent, bool isUncle, out string? error)
    {
        if (!base.Validate<TOrphaned>(header, parent, isUncle, out error)) return false;
        // AIP-22 stage 4 checkpoint: before the anchor check and independent of it (a header without a hash at a checkpoint
        // height is refused, fail-closed)
        string? cp = _checkpoint.Refusal(header.Number, header.Hash?.Bytes.ToArray() ?? Array.Empty<byte>());
        if (cp is not null)
        {
            error = cp;
            if (_log.IsWarn) _log.Warn(cp);
            return false;
        }
        if (isUncle || parent is null || !_anchorRule.Configured) return true;

        QbftBlockHeader? h = TryConvert(header);
        QbftBlockHeader? p = TryConvert(parent);
        if (h is null || p is null)
        {
            // A header the base class accepted but whose QBFT view cannot be rebuilt: say so out
            // loud rather than let it pass unremarked. Silence here would be the same failure this
            // whole rule exists to end.
            if (_log.IsWarn)
                _log.Warn($"AERE PQ ANCHOR: could not rebuild the QBFT view of block {header.Number}; " +
                          "its anchor certificate was NOT checked.");
            return true;
        }

        PqAnchorResult result = _anchorRule.Check(h, p);
        if (result.IsRefusal)
        {
            error = $"AERE PQ ANCHOR: {result.Detail}";
            if (_log.IsWarn) _log.Warn($"AERE PQ ANCHOR: block {header.Number} REJECTED - {result.Detail}");
            return false;
        }
        if (result.IsValid && _log.IsInfo)
            _log.Info($"AERE PQ ANCHOR: {result.Detail}");
        return true;
    }

    /// <summary>Nethermind header -> the QBFT view the anchor rule reads.</summary>
    private static QbftBlockHeader? TryConvert(BlockHeader h)
    {
        try
        {
            return new QbftBlockHeader
            {
                Number = h.Number,
                ParentHash = h.ParentHash?.Bytes.ToArray() ?? Array.Empty<byte>(),
                OmmersHash = h.UnclesHash?.Bytes.ToArray() ?? Array.Empty<byte>(),
                Beneficiary = h.Beneficiary?.Bytes.ToArray() ?? Array.Empty<byte>(),
                StateRoot = h.StateRoot?.Bytes.ToArray() ?? Array.Empty<byte>(),
                TransactionsRoot = h.TxRoot?.Bytes.ToArray() ?? Array.Empty<byte>(),
                ReceiptsRoot = h.ReceiptsRoot?.Bytes.ToArray() ?? Array.Empty<byte>(),
                LogsBloom = h.Bloom?.Bytes.ToArray() ?? Array.Empty<byte>(),
                Difficulty = Minimal(h.Difficulty.ToBigEndian()),
                GasLimit = MinimalOf(h.GasLimit),
                GasUsed = MinimalOf(h.GasUsed),
                Timestamp = MinimalOf((long)h.Timestamp),
                ExtraData = h.ExtraData ?? Array.Empty<byte>(),
                MixHash = h.MixHash?.Bytes.ToArray() ?? Array.Empty<byte>(),
                Nonce = NonceBytes(h.Nonce),
                BaseFeePerGas = h.BaseFeePerGas.IsZero ? null : Minimal(h.BaseFeePerGas.ToBigEndian()),
                WithdrawalsRoot = h.WithdrawalsRoot?.Bytes.ToArray(),
                BlobGasUsed = h.BlobGasUsed is null ? null : MinimalOf((long)h.BlobGasUsed.Value),
                ExcessBlobGas = h.ExcessBlobGas is null ? null : MinimalOf((long)h.ExcessBlobGas.Value),
                ParentBeaconBlockRoot = h.ParentBeaconBlockRoot?.Bytes.ToArray(),
                RequestsHash = h.RequestsHash?.Bytes.ToArray(),
            };
        }
        catch
        {
            return null;
        }
    }

    private static byte[] NonceBytes(ulong nonce)
    {
        byte[] b = BitConverter.GetBytes(nonce);
        if (BitConverter.IsLittleEndian) Array.Reverse(b);
        return b;
    }

    private static byte[] MinimalOf(long value) =>
        value == 0 ? Array.Empty<byte>()
                   : Minimal(((BigInteger)value).ToByteArray(isUnsigned: true, isBigEndian: true));

    private static byte[] Minimal(byte[] be)
    {
        int i = 0;
        while (i < be.Length && be[i] == 0) i++;
        byte[] r = new byte[be.Length - i];
        Array.Copy(be, i, r, 0, r.Length);
        return r;
    }
}
