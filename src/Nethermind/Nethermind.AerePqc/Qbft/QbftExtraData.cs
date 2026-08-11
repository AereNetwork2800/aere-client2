// Decoder for the Hyperledger Besu QBFT (IBFT 2.0 / EEA QBFT) block-header
// extraData, confirmed byte-for-byte against AERE chain 2800 headers.
//
// Layout (RLP list of 5):
//   [ vanity(32 bytes),
//     validators(list of 20-byte addresses, sorted ascending),
//     vote(RLP: empty list = no vote, or [candidate(20), voteType]),
//     round(RLP scalar, 0 == 0x80),
//     committedSeals(list of 65-byte ECDSA seals r||s||v) ]
//
// The vote and validators sub-lists are retained as raw RLP subtrees so that the
// re-encoded (seal-stripped) extraData is byte-identical to what Besu hashes.

using System;
using System.Collections.Generic;

namespace Nethermind.AerePqc.Qbft;

public sealed class QbftExtraData
{
    public byte[] Vanity { get; }
    public IReadOnlyList<byte[]> Validators { get; }
    public IReadOnlyList<byte[]> CommittedSeals { get; }
    public byte[] RoundBytes { get; }               // minimal big-endian; empty == round 0
    public long Round { get; }

    private readonly RlpItem _vanityItem;
    private readonly RlpItem _validatorsItem;
    private readonly RlpItem _voteItem;

    private QbftExtraData(RlpItem vanity, RlpItem validators, RlpItem vote,
                          byte[] roundBytes, IReadOnlyList<byte[]> seals,
                          IReadOnlyList<byte[]> validatorAddrs)
    {
        _vanityItem = vanity;
        _validatorsItem = validators;
        _voteItem = vote;
        Vanity = ((RlpBytes)vanity).Value;
        Validators = validatorAddrs;
        CommittedSeals = seals;
        RoundBytes = roundBytes;
        Round = ToLong(roundBytes);
    }

    public static QbftExtraData Decode(byte[] extraData)
    {
        // AERE 2026-08-08: chain 2800 carries a SIXTH element from the Falcon seal-attachment
        // height onward. Measured the hard way: this decoder demanded exactly five, so the second
        // client stopped dead at 12,900,116 - the last block before the first six-element header -
        // and disconnected from every peer. The block-hashing path had already been taught element
        // six; this one, the SEAL-VALIDATION path, had not. One patch, two call sites, only one fixed.
        //
        // Six is the CEILING, not a wildcard: a seventh element is still refused, so a future
        // addition cannot slip in unnoticed behind this relaxation.
        //
        // EncodeWithoutSeals below rebuilds exactly five items from the retained subtrees, so the
        // sixth is dropped before re-encoding - which is precisely what Besu does, and precisely why
        // the Falcon certificate never enters the block hash.
        if (Rlp.Decode(extraData) is not RlpList top || (top.Items.Count != 5 && top.Items.Count != 6))
            throw new FormatException("QBFT extraData must be an RLP list of 5 or 6 items");

        RlpItem vanity = top.Items[0];
        if (vanity is not RlpBytes vb || vb.Value.Length != 32)
            throw new FormatException("QBFT vanity must be 32 bytes");

        if (top.Items[1] is not RlpList valsList)
            throw new FormatException("QBFT validators must be a list");
        var vals = new List<byte[]>(valsList.Items.Count);
        foreach (RlpItem it in valsList.Items)
        {
            if (it is not RlpBytes ab || ab.Value.Length != 20)
                throw new FormatException("QBFT validator must be a 20-byte address");
            vals.Add(ab.Value);
        }

        RlpItem vote = top.Items[2];

        if (top.Items[3] is not RlpBytes roundB)
            throw new FormatException("QBFT round must be a scalar");

        if (top.Items[4] is not RlpList sealsList)
            throw new FormatException("QBFT committedSeals must be a list");
        var seals = new List<byte[]>(sealsList.Items.Count);
        foreach (RlpItem it in sealsList.Items)
        {
            if (it is not RlpBytes sb || sb.Value.Length != 65)
                throw new FormatException("QBFT committed seal must be 65 bytes");
            seals.Add(sb.Value);
        }

        return new QbftExtraData(vanity, top.Items[1], vote, roundB.Value, seals, vals);
    }

    /// <summary>
    /// Re-encode the extraData with the committed seals removed and the round set
    /// to <paramref name="roundBytes"/>. Besu's on-chain block hash uses round=0
    /// (empty); the committed-seal signing hash uses the header's actual round.
    /// </summary>
    public byte[] EncodeWithoutSeals(byte[] roundBytes)
    {
        var list = new RlpList()
            .Add(_vanityItem)
            .Add(_validatorsItem)
            .Add(_voteItem)
            .Add(new RlpBytes(roundBytes))
            .Add(new RlpList());
        return list.Encode();
    }

    private static long ToLong(byte[] be)
    {
        long v = 0;
        foreach (byte b in be) v = (v << 8) | b;
        return v;
    }
}
