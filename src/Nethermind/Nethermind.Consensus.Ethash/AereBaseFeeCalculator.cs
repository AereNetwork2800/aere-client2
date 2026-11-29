// SPDX-FileCopyrightText: 2026 AERE Network
// SPDX-License-Identifier: LGPL-3.0-only

using Nethermind.Core;
using Nethermind.Core.Specs;
using Nethermind.Int256;

namespace Nethermind.Consensus.Ethash;

/// <summary>
/// AERE base-fee floor fork, chain 2800. The .NET twin of the Besu rule that produced the
/// live chain.
///
/// Besu side (canonical, it produced every block of 2800):
///   patches/0004-aere-basefee-floor.patch of the public recipe (aere-node) patches
///   ethereum/core/src/main/java/org/hyperledger/besu/ethereum/mainnet/feemarket/LondonFeeMarket.java
///   - lines 46-49 (patched file): the two fork parameters, read from Java system properties
///       aere.basefee.floor.forkBlock (default Long.MAX_VALUE = never active)
///       aere.basefee.floor.value     (default 1_000_000_000)
///   - lines 105-114: applyAereBaseFeeFloor(blockNumber, fee)
///       if (blockNumber >= FORK_BLOCK and fee &lt; FLOOR) return FLOOR; else return fee;
///   - lines 124, 130, 150: the three return sites of computeBaseFee routed through it.
///
/// Three properties of the Besu rule that this class reproduces exactly:
///   1. The clamp is applied AFTER the EIP-1559 delta, never before. The delta is computed
///      from the unclamped parent base fee exactly as in stock EIP-1559; only the result is
///      raised to the floor.
///   2. The gate is the number of the block BEING computed (the child), not the parent.
///      Besu's computeBaseFee takes that block number as its first argument. Here the child
///      is parent.Number + 1. So block 10,141,734 itself is floored; 10,141,733 is not.
///   3. It is a max(), not an assignment: a computed fee above the floor is left alone.
///      On chain 2800 that path is never exercised while blocks are empty, but the rule is
///      the same one Besu runs.
///
/// It applies to all three Besu return paths, including the "parent gas used == target"
/// short circuit and the London-transition initial base fee. Wrapping an inner
/// <see cref="IBaseFeeCalculator"/> gives the same coverage in one place, because every
/// path of <see cref="DefaultBaseFeeCalculator"/> returns through this method.
///
/// Configuration lives in the chainspec, never in code: engine.NethDev.params
///   "aereBaseFeeFloorForkBlock": 10141734
///   "aereBaseFeeFloorValue": "0x3b9aca00"
/// When either is absent this calculator is not installed at all and the client behaves
/// exactly like stock Nethermind, mirroring Besu's dormant default.
/// </summary>
/// <remarks>
/// Why not the pre-existing <c>eip1559BaseFeeMinValue</c> / <c>eip1559BaseFeeMinValueTransition</c>
/// chainspec parameters, which express the same clamp inside <see cref="DefaultBaseFeeCalculator"/>?
/// Because on this chainspec they cannot express this fork. ChainSpecBasedSpecProvider builds the
/// timestamp-activated release specs with <c>activationBlockNumber = biggestBlockTransition</c>
/// (CreateTransitions), and chain 2800 has timestamp forks from 0x6a1b877b onwards while block
/// 10,141,734 has timestamp 0x6a5a6f7a, far past it. Adding a block transition at 10,141,734 would
/// therefore stamp every timestamp-activated release spec with releaseStartBlock = 10,141,734 and
/// switch the floor on for every block whose timestamp is at or past the first timestamp fork,
/// which is millions of blocks BEFORE the fork. That is the failure mode where a client agrees for
/// a while and then diverges. Gating inside the calculator on the child block number cannot drift.
/// AereBaseFeeFloorForkTests.Chainspec_min_value_transition_would_activate_the_floor_too_early
/// asserts that this trap is real rather than hypothetical.
/// </remarks>
public sealed class AereBaseFeeCalculator(long forkBlock, UInt256 floorValue, IBaseFeeCalculator inner)
    : IBaseFeeCalculator
{
    /// <summary>First block number at which the floor is enforced. 10,141,734 on chain 2800.</summary>
    public long ForkBlock { get; } = forkBlock;

    /// <summary>Minimum base fee from <see cref="ForkBlock"/> onwards. 1 Gwei on chain 2800.</summary>
    public UInt256 FloorValue { get; } = floorValue;

    /// <summary>The unmodified EIP-1559 calculation the floor is layered on top of.</summary>
    public IBaseFeeCalculator Inner { get; } = inner;

    // The historical exception does NOT live here. See Nethermind.Core.AereFloorLapse and HeaderValidator:
    // in that interval the fee is not a function of the parent, so no calculation reproduces it.
    // The calculator stays the CLEAN rule; validation is what accepts the header as it is.

    public UInt256 Calculate(BlockHeader parent, IEip1559Spec specFor1559)
    {
        UInt256 baseFee = Inner.Calculate(parent, specFor1559);

        // Besu gates on the number of the block being produced or validated, which is the
        // child of the header we are given.
        long blockNumber = parent.Number + 1;

        return blockNumber >= ForkBlock ? UInt256.Max(baseFee, FloorValue) : baseFee;
    }
}
