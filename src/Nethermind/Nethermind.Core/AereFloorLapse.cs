// SPDX-FileCopyrightText: 2026 Demerzel Solutions Limited
// SPDX-License-Identifier: LGPL-3.0-only

namespace Nethermind.Core;

/// <summary>
/// The one historical range in which chain 2800 did not apply its own base-fee floor.
///
/// <para>WHAT HAPPENED. The <c>aere.basefee.floor</c> fork is live from block 10,141,734 with a
/// 1 Gwei floor. On 2026-08-09 the seven validators lost the system properties that switch it on:
/// the script that wrote the post-quantum anchor configuration rewrote <c>BESU_OPTS</c> and dropped
/// every other <c>aere.*</c> property with it. For about sixteen hours the floor was not applied.</para>
///
/// <para>WHY THIS IS NOT A CALCULATION RULE, and the first attempt got this wrong. Inside the range
/// the base fee is NOT a function of the parent header. Some producers still carried the floor and
/// some did not, so the value depends on WHICH validator won the round: block 12,978,617 is
/// 875,000,000 wei (a producer without the floor, one EIP-1559 decay step from 1 Gwei) and its child
/// 12,978,618 is back at 1,000,000,000 (a producer with it). No deterministic calculation can
/// reproduce that alternation. The exception therefore belongs at VALIDATION: over this range the
/// header's own <c>baseFeePerGas</c> is accepted as given, which is exactly what Besu does on every
/// block and the reason the chain never halted.</para>
///
/// <para>HOW THE BOUNDS WERE FOUND. Not by binary search: the violations are intermittent, so the
/// predicate is not monotone and a binary search returns a meaningless answer. It returned 12,978,949
/// on the first attempt, 332 blocks too late. The real lower bound came from the second client
/// refusing to sync past 12,978,617, then confirmed by exhaustive scan: the 500 blocks
/// 12,978,117-12,978,616 contain zero violations, and the 2,000 blocks after 13,087,959 contain zero.</para>
///
/// <para>THE BOUNDS ARE FIXED IN CODE ON PURPOSE. A range a node could widen at runtime would let a
/// future lapse pass unnoticed. Outside it the floor is validated normally, so a NEW violation still
/// stops this client, which is what should happen.</para>
/// </summary>
public static class AereFloorLapse
{
    /// <summary>Chain id this exception applies to. It applies to no other chain.</summary>
    public const ulong ChainId = 2800;

    /// <summary>First block of the lapse, inclusive.</summary>
    public const long FirstBlock = 12_978_617;

    /// <summary>Last block of the lapse, inclusive.</summary>
    public const long LastBlock = 13_087_959;

    /// <summary>
    /// First block of the SECOND lapse, inclusive. On 2026-08-12 an operational rollback on one
    /// validator briefly restored a container whose properties predated the floor fork, and that
    /// validator's next thirteen proposals, every ninth block from 13,596,033 to 13,596,141, carry
    /// 875,000,000 wei, one EIP-1559 decay step below the 1 Gwei floor. Measured exhaustively on
    /// 2026-08-14: exactly thirteen violations in that range and none in the 300 blocks after it.
    /// The producing client accepted them because its QBFT ruleset does not validate baseFee at
    /// all; this client stopped at 13,596,032, which is precisely the job its stricter floor
    /// validation exists to do. The blocks are final, so a follower must carry a dated exception
    /// for them, bounded in code for the same reason as the first lapse.
    /// </summary>
    public const long SecondLapseFirstBlock = 13_596_033;

    /// <summary>Last block of the second lapse, inclusive.</summary>
    public const long SecondLapseLastBlock = 13_596_141;

    /// <summary>True only for blocks inside one of the historical lapses.</summary>
    public static bool Covers(long blockNumber) =>
        (blockNumber >= FirstBlock && blockNumber <= LastBlock)
        || (blockNumber >= SecondLapseFirstBlock && blockNumber <= SecondLapseLastBlock);
}
