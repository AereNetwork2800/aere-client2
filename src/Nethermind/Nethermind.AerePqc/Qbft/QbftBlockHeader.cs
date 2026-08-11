// Block-header model + Besu-faithful RLP serialization for AERE chain 2800.
// Field order and the fork-gated presence of the trailing fields were confirmed
// by reproducing real on-chain block hashes (see the test-suite / report):
//
//   parentHash, ommersHash, beneficiary, stateRoot, transactionsRoot,
//   receiptsRoot, logsBloom, difficulty, number, gasLimit, gasUsed, timestamp,
//   extraData, mixHash, nonce,
//   [baseFeePerGas]            (London)
//   [withdrawalsRoot]          (Shanghai)
//   [blobGasUsed, excessBlobGas, parentBeaconBlockRoot]  (Cancun)
//   [requestsHash]             (Prague)
//
// Optional trailing fields are included in the RLP only when present (non-null),
// matching Besu's per-fork header schedule. AERE's early blocks are 17-field
// (London+Shanghai); post-Cancun/Prague blocks are 21-field.

using System;

namespace Nethermind.AerePqc.Qbft;

public sealed class QbftBlockHeader
{
    public long Number { get; init; }

    public required byte[] ParentHash { get; init; }
    public required byte[] OmmersHash { get; init; }      // sha3Uncles
    public required byte[] Beneficiary { get; init; }     // miner / coinbase / proposer
    public required byte[] StateRoot { get; init; }
    public required byte[] TransactionsRoot { get; init; }
    public required byte[] ReceiptsRoot { get; init; }
    public required byte[] LogsBloom { get; init; }
    public required byte[] Difficulty { get; init; }      // scalar (minimal)
    public required byte[] GasLimit { get; init; }        // scalar
    public required byte[] GasUsed { get; init; }         // scalar
    public required byte[] Timestamp { get; init; }       // scalar
    public required byte[] ExtraData { get; init; }       // full, WITH committed seals
    public required byte[] MixHash { get; init; }
    public required byte[] Nonce { get; init; }           // 8 bytes

    public byte[]? BaseFeePerGas { get; init; }           // scalar (London)
    public byte[]? WithdrawalsRoot { get; init; }         // Shanghai
    public byte[]? BlobGasUsed { get; init; }             // scalar (Cancun)
    public byte[]? ExcessBlobGas { get; init; }           // scalar (Cancun)
    public byte[]? ParentBeaconBlockRoot { get; init; }   // Cancun
    public byte[]? RequestsHash { get; init; }            // Prague

    /// <summary>
    /// Build the header RLP list, substituting <paramref name="extraDataOverride"/>
    /// for the extraData field (used to strip committed seals for hashing).
    /// </summary>
    public RlpList ToRlp(byte[] extraDataOverride)
    {
        var list = new RlpList()
            .Add(new RlpBytes(ParentHash))
            .Add(new RlpBytes(OmmersHash))
            .Add(new RlpBytes(Beneficiary))
            .Add(new RlpBytes(StateRoot))
            .Add(new RlpBytes(TransactionsRoot))
            .Add(new RlpBytes(ReceiptsRoot))
            .Add(new RlpBytes(LogsBloom))
            .Add(new RlpBytes(Difficulty))
            .Add(RlpBytes.Scalar(Number))
            .Add(new RlpBytes(GasLimit))
            .Add(new RlpBytes(GasUsed))
            .Add(new RlpBytes(Timestamp))
            .Add(new RlpBytes(extraDataOverride))
            .Add(new RlpBytes(MixHash))
            .Add(new RlpBytes(Nonce));

        if (BaseFeePerGas != null) list.Add(new RlpBytes(BaseFeePerGas));
        if (WithdrawalsRoot != null) list.Add(new RlpBytes(WithdrawalsRoot));
        if (BlobGasUsed != null) list.Add(new RlpBytes(BlobGasUsed));
        if (ExcessBlobGas != null) list.Add(new RlpBytes(ExcessBlobGas));
        if (ParentBeaconBlockRoot != null) list.Add(new RlpBytes(ParentBeaconBlockRoot));
        if (RequestsHash != null) list.Add(new RlpBytes(RequestsHash));
        return list;
    }
}
