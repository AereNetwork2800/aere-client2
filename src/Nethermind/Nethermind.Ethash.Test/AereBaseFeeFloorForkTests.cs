// SPDX-FileCopyrightText: 2026 AERE Network
// SPDX-License-Identifier: LGPL-3.0-only

using System;
using System.Collections.Generic;
using System.IO;
using System.Text.Json;
using Nethermind.Consensus.Ethash;
using Nethermind.Core;
using Nethermind.Core.Crypto;
using Nethermind.Core.Specs;
using Nethermind.Int256;
using Nethermind.Logging;
using Nethermind.Serialization.Json;
using Nethermind.Specs.ChainSpecStyle;
using NUnit.Framework;

namespace Nethermind.Ethash.Test;

/// <summary>
/// Differential test for the AERE base-fee floor fork of chain 2800.
///
/// The other implementation is not a model, it is the live chain: every block in
/// TestData/basefee-corpus.json was produced and sealed by the Besu fork carrying
/// patches/0004-aere-basefee-floor.patch of the public recipe (aere-node), so its baseFeePerGas IS Besu's
/// computeBaseFee output for the recorded parent. The corpus was captured from
/// rpc2.aere.network (a non-validator public RPC of chain 2800).
///
/// The corpus spans before, exactly at, and after block 10,141,734, and the boundary
/// blocks 10,141,733 / 10,141,734 / 10,141,735 are present explicitly.
/// </summary>
public class AereBaseFeeFloorForkTests
{
    private const long ForkBlock = 10_141_734;
    private static readonly UInt256 FloorValue = 1_000_000_000;

    private sealed record CorpusEntry(
        long Child,
        long ParentNumber,
        long ParentGasLimit,
        long ParentGasUsed,
        UInt256 ParentBaseFeePerGas,
        ulong ParentTimestamp,
        ulong ChildTimestamp,
        UInt256 ChildBaseFeePerGasBesu);

    private static string TestDataPath(string name) =>
        Path.Combine(TestContext.CurrentContext.TestDirectory, "TestData", name);

    private static List<CorpusEntry> LoadCorpus()
    {
        using JsonDocument doc = JsonDocument.Parse(File.ReadAllText(TestDataPath("basefee-corpus.json")));
        Assert.That(doc.RootElement.GetProperty("forkBlock").GetInt64(), Is.EqualTo(ForkBlock),
            "corpus was captured for a different fork block");

        List<CorpusEntry> entries = [];
        foreach (JsonElement e in doc.RootElement.GetProperty("entries").EnumerateArray())
        {
            entries.Add(new CorpusEntry(
                e.GetProperty("child").GetInt64(),
                e.GetProperty("parentNumber").GetInt64(),
                e.GetProperty("parentGasLimit").GetInt64(),
                e.GetProperty("parentGasUsed").GetInt64(),
                (UInt256)e.GetProperty("parentBaseFeePerGas").GetUInt64(),
                e.GetProperty("parentTimestamp").GetUInt64(),
                e.GetProperty("childTimestamp").GetUInt64(),
                (UInt256)e.GetProperty("childBaseFeePerGas_besu").GetUInt64()));
        }

        Assert.That(entries, Is.Not.Empty);
        return entries;
    }

    private static ChainSpec LoadLiveChainSpec() =>
        new ChainSpecFileLoader(new EthereumJsonSerializer(), LimboLogs.Instance)
            .LoadEmbeddedOrFromFile(TestDataPath("aere-live-chainspec.json"));

    private static BlockHeader ParentHeaderOf(CorpusEntry e)
    {
        BlockHeader header = new(
            Keccak.Zero, Keccak.OfAnEmptySequenceRlp, Address.Zero, UInt256.One,
            e.ParentNumber, e.ParentGasLimit, e.ParentTimestamp, [])
        {
            GasUsed = e.ParentGasUsed,
            BaseFeePerGas = e.ParentBaseFeePerGas
        };
        return header;
    }

    /// <summary>The chainspec really carries the fork parameters, and they really bind.</summary>
    [Test]
    public void Chainspec_installs_the_floor_calculator_with_the_live_parameters()
    {
        ChainSpec chainSpec = LoadLiveChainSpec();
        NethDevChainSpecEngineParameters engineParams =
            chainSpec.EngineChainSpecParametersProvider.GetChainSpecParameters<NethDevChainSpecEngineParameters>();

        Assert.That(engineParams.AereBaseFeeFloorForkBlock, Is.EqualTo(ForkBlock));
        Assert.That(engineParams.AereBaseFeeFloorValue, Is.EqualTo(FloorValue));

        ChainSpecBasedSpecProvider provider = new(chainSpec);
        IReleaseSpec spec = provider.GetSpec(new ForkActivation(ForkBlock, 1_784_311_675));

        Assert.That(spec.BaseFeeCalculator, Is.TypeOf<AereBaseFeeCalculator>());
        AereBaseFeeCalculator calculator = (AereBaseFeeCalculator)spec.BaseFeeCalculator;
        Assert.That(calculator.ForkBlock, Is.EqualTo(ForkBlock));
        Assert.That(calculator.FloorValue, Is.EqualTo(FloorValue));
        Assert.That(calculator.Inner, Is.TypeOf<DefaultBaseFeeCalculator>());
    }

    /// <summary>
    /// The differential assertion. For every real parent in the corpus the client must compute
    /// exactly the base fee Besu sealed into the real child block.
    /// </summary>
    [Test]
    public void Client_agrees_with_the_live_Besu_chain_on_every_corpus_block()
    {
        ChainSpecBasedSpecProvider provider = new(LoadLiveChainSpec());
        List<string> rows = [];
        List<string> failures = [];

        foreach (CorpusEntry e in LoadCorpus())
        {
            IReleaseSpec spec = provider.GetSpec(new ForkActivation(e.Child, e.ChildTimestamp));
            UInt256 withFloor = BaseFeeCalculator.Calculate(ParentHeaderOf(e), spec);
            UInt256 withoutFloor = new DefaultBaseFeeCalculator().Calculate(ParentHeaderOf(e), spec);

            rows.Add($"  child {e.Child,10}  parentBaseFee {e.ParentBaseFeePerGas,12}  " +
                     $"besu {e.ChildBaseFeePerGasBesu,12}  nethermind {withFloor,12}  " +
                     $"stockNethermind(noFloor) {withoutFloor,12}  " +
                     $"{(withFloor == e.ChildBaseFeePerGasBesu ? "AGREE" : "DIVERGE")}");

            if (withFloor != e.ChildBaseFeePerGasBesu)
            {
                failures.Add($"block {e.Child}: besu {e.ChildBaseFeePerGasBesu}, nethermind {withFloor}");
            }
        }

        TestContext.Out.WriteLine("AERE base-fee floor differential, real blocks of chain 2800:");
        foreach (string row in rows) TestContext.Out.WriteLine(row);

        Assert.That(failures, Is.Empty, string.Join(Environment.NewLine, failures));
    }

    /// <summary>
    /// The boundary, spelled out. Below the fork block the floor must not apply, at and above
    /// it must. 10,141,733 carries 7 wei on the live chain, 10,141,734 carries 1 Gwei.
    /// </summary>
    [Test]
    public void Floor_switches_on_exactly_at_the_fork_block_and_not_one_block_earlier()
    {
        ChainSpecBasedSpecProvider provider = new(LoadLiveChainSpec());
        Dictionary<long, CorpusEntry> byChild = [];
        foreach (CorpusEntry e in LoadCorpus()) byChild[e.Child] = e;

        foreach (long child in new[] { ForkBlock - 1, ForkBlock, ForkBlock + 1 })
        {
            Assert.That(byChild.ContainsKey(child), $"corpus is missing boundary block {child}");
        }

        CorpusEntry last = byChild[ForkBlock - 1];
        CorpusEntry first = byChild[ForkBlock];
        CorpusEntry second = byChild[ForkBlock + 1];

        UInt256 Compute(CorpusEntry e) =>
            BaseFeeCalculator.Calculate(ParentHeaderOf(e), provider.GetSpec(new ForkActivation(e.Child, e.ChildTimestamp)));

        Assert.That(last.ChildBaseFeePerGasBesu, Is.EqualTo((UInt256)7), "live chain: last pre-fork block");
        Assert.That(Compute(last), Is.EqualTo((UInt256)7), "the floor must NOT apply at forkBlock - 1");

        Assert.That(first.ChildBaseFeePerGasBesu, Is.EqualTo(FloorValue), "live chain: the fork block itself");
        Assert.That(Compute(first), Is.EqualTo(FloorValue), "the floor must apply at the fork block");

        Assert.That(Compute(second), Is.EqualTo(FloorValue));
    }

    /// <summary>
    /// The floor is load-bearing, not cosmetic: without it the client reproduces exactly the
    /// stall observed on the second client, "Expected base fee: 7, Current base fee: 1000000000",
    /// and it keeps diverging on every later block, not only on the boundary.
    /// </summary>
    [Test]
    public void Without_the_floor_the_client_reproduces_the_observed_stall()
    {
        ChainSpecBasedSpecProvider provider = new(LoadLiveChainSpec());
        int divergences = 0;

        foreach (CorpusEntry e in LoadCorpus())
        {
            IReleaseSpec spec = provider.GetSpec(new ForkActivation(e.Child, e.ChildTimestamp));
            UInt256 stock = new DefaultBaseFeeCalculator().Calculate(ParentHeaderOf(e), spec);

            if (e.Child < ForkBlock)
            {
                Assert.That(stock, Is.EqualTo(e.ChildBaseFeePerGasBesu),
                    $"pre-fork block {e.Child} must agree even without the floor");
            }
            else
            {
                Assert.That(stock, Is.Not.EqualTo(e.ChildBaseFeePerGasBesu),
                    $"post-fork block {e.Child} must diverge without the floor");
                divergences++;
            }

            if (e.Child == ForkBlock)
            {
                // The exact pair from the second client log, 2026-08-01 01:11:37Z.
                Assert.That(stock, Is.EqualTo((UInt256)7));
                Assert.That(e.ChildBaseFeePerGasBesu, Is.EqualTo((UInt256)1_000_000_000));
            }

            if (e.Child == ForkBlock + 1)
            {
                // One block later the unfloored decay is visible: 1 Gwei - 1 Gwei/8.
                Assert.That(stock, Is.EqualTo((UInt256)875_000_000));
            }
        }

        Assert.That(divergences, Is.GreaterThan(1),
            "the corpus must contain more than the boundary block after the fork");
    }

    /// <summary>
    /// Why the pre-existing eip1559BaseFeeMinValue chainspec parameters were NOT used.
    /// They express the same clamp, but on this chainspec they activate it millions of blocks
    /// too early, because ChainSpecBasedSpecProvider stamps every timestamp-activated release
    /// spec with the biggest block transition. This test fails if that ever stops being true,
    /// at which point the simpler configuration becomes available.
    /// </summary>
    [Test]
    public void Chainspec_min_value_transition_would_activate_the_floor_too_early()
    {
        ChainSpec chainSpec = LoadLiveChainSpec();
        chainSpec.Parameters.Eip1559BaseFeeMinValueTransition = ForkBlock;
        chainSpec.Parameters.Eip1559BaseFeeMinValue = FloorValue;

        ChainSpecBasedSpecProvider provider = new(chainSpec);

        // Block 10,000,000 on chain 2800, timestamp 1784238323: far below the fork block, but its
        // timestamp is past the first timestamp fork (0x6a1b877b = 1780189051), so spec lookup
        // takes the timestamp branch.
        IReleaseSpec preForkSpec = provider.GetSpec(new ForkActivation(10_000_000, 1_784_238_323));

        Assert.That(preForkSpec.Eip1559BaseFeeMinValue, Is.EqualTo(FloorValue),
            "if this ever becomes null, the block-number transition has become safe to use here");
    }

    // ---------------------------------------------------------------------------------------
    // THE HISTORICAL EXCEPTION: blocks 12,978,617 - 13,087,959 of chain 2800 do not respect the floor.
    //
    // The producers lost the `aere.basefee.floor` properties for ~16 hours on 2026-08-09.
    //
    // WHERE THE EXCEPTION LIVES, and the first attempt put it in the wrong place. NOT in the calculator. In the
    // interval the fee is not a function of the parent: some producers had the floor and others did not, so the
    // value depends on WHICH validator won the round. Block 12,978,617 is 875,000,000 (a producer without the floor, one
    // step of decay) and its child 12,978,618 is back at 1,000,000,000 (a producer with the floor). No deterministic
    // calculation reproduces the alternation. The first form of the patch skipped the floor in the calculator
    // and moved the error from 12,978,617 to 12,978,618, that is, it changed the symptom, not the cause.
    //
    // The calculator stays the CLEAN RULE. The exception lives in VALIDATION, in HeaderValidator, which in this
    // interval accepts the fee in the header as it is. See Nethermind.Core.AereFloorLapse.
    // ---------------------------------------------------------------------------------------

    /// <summary>The bounds are exact, inclusive, and read from the code, not from a comment.</summary>
    [Test]
    public void The_lapse_bounds_are_exactly_the_measured_ones()
    {
        Assert.That(AereFloorLapse.ChainId, Is.EqualTo(2800UL));
        Assert.That(AereFloorLapse.FirstBlock, Is.EqualTo(12_978_617L));
        Assert.That(AereFloorLapse.LastBlock, Is.EqualTo(13_087_959L));
        Assert.That(AereFloorLapse.Covers(12_978_616L), Is.False, "the block before the interval");
        Assert.That(AereFloorLapse.Covers(12_978_617L), Is.True, "the first block of the interval");
        Assert.That(AereFloorLapse.Covers(13_087_959L), Is.True, "the last block, inclusive");
        Assert.That(AereFloorLapse.Covers(13_087_960L), Is.False, "the block after the interval");
    }

    /// <summary>
    /// THE CALCULATOR STAYS PURE: it applies the floor INSIDE the interval too. If this test fails,
    /// someone has moved the exception back into the calculator, where it cannot work.
    /// </summary>
    [TestCase(12_978_617L, TestName = "the first block of the interval")]
    [TestCase(13_000_000L, TestName = "the middle of the interval")]
    [TestCase(13_087_959L, TestName = "the last block of the interval")]
    public void The_calculator_still_applies_the_floor_inside_the_lapse(long child)
    {
        ChainSpecBasedSpecProvider provider = new(LoadLiveChainSpec());
        IReleaseSpec spec = provider.GetSpec(new ForkActivation(child, 1_784_311_675));
        AereBaseFeeCalculator calc = (AereBaseFeeCalculator)spec.BaseFeeCalculator;

        BlockHeader parent = new(
            Keccak.Zero, Keccak.OfAnEmptySequenceRlp, Address.Zero, UInt256.One,
            child - 1, 30_000_000L, 1_784_311_675UL, [])
        {
            GasUsed = 0,
            BaseFeePerGas = FloorValue
        };

        Assert.That(AereFloorLapse.Covers(child), Is.True);
        Assert.That(calc.Calculate(parent, spec), Is.EqualTo(FloorValue),
            "the calculator must not know about the interval: there the fee is not a function of the parent");
    }
}
