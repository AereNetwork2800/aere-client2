// SPDX-FileCopyrightText: 2026 AERE Network
// SPDX-License-Identifier: LGPL-3.0-only
//
// Maps a Nethermind BlockHeader onto the AERE QBFT header model so the proven
// QBFT validator (block-hash recompute, committed-seal recovery + quorum,
// round-robin proposer) can run over headers that Nethermind decoded/received.
// Field order + fork-gated trailing fields mirror Besu's header schedule.

using System;
using Nethermind.Core;
using Nethermind.Int256;
using Nethermind.AerePqc.Qbft;

namespace Nethermind.AerePqc.Consensus;

public static class NethermindHeaderAdapter
{
    public static QbftBlockHeader ToQbft(BlockHeader h)
    {
        return new QbftBlockHeader
        {
            Number = h.Number,
            ParentHash = h.ParentHash!.Bytes.ToArray(),
            OmmersHash = h.UnclesHash!.Bytes.ToArray(),
            Beneficiary = h.Beneficiary!.Bytes.ToArray(),
            StateRoot = h.StateRoot!.Bytes.ToArray(),
            TransactionsRoot = h.TxRoot!.Bytes.ToArray(),
            ReceiptsRoot = h.ReceiptsRoot!.Bytes.ToArray(),
            LogsBloom = h.Bloom!.Bytes.ToArray(),
            Difficulty = MinBE(h.Difficulty),
            GasLimit = MinBE((ulong)h.GasLimit),
            GasUsed = MinBE((ulong)h.GasUsed),
            Timestamp = MinBE(h.Timestamp),
            ExtraData = h.ExtraData,
            MixHash = h.MixHash!.Bytes.ToArray(),
            Nonce = Be8(h.Nonce),
            BaseFeePerGas = h.BaseFeePerGas.IsZero ? Array.Empty<byte>() : MinBE(h.BaseFeePerGas),
            WithdrawalsRoot = h.WithdrawalsRoot?.Bytes.ToArray(),
            BlobGasUsed = h.BlobGasUsed.HasValue ? MinBE(h.BlobGasUsed.Value) : null,
            ExcessBlobGas = h.ExcessBlobGas.HasValue ? MinBE(h.ExcessBlobGas.Value) : null,
            ParentBeaconBlockRoot = h.ParentBeaconBlockRoot?.Bytes.ToArray(),
            RequestsHash = h.RequestsHash?.Bytes.ToArray(),
        };
    }

    private static byte[] MinBE(UInt256 v)
    {
        if (v.IsZero) return Array.Empty<byte>();
        byte[] be = new byte[32];
        v.ToBigEndian(be);
        int i = 0;
        while (i < 32 && be[i] == 0) i++;
        byte[] outp = new byte[32 - i];
        Buffer.BlockCopy(be, i, outp, 0, outp.Length);
        return outp;
    }

    private static byte[] MinBE(ulong v)
    {
        if (v == 0) return Array.Empty<byte>();
        int n = 0; ulong t = v; while (t > 0) { n++; t >>= 8; }
        byte[] outp = new byte[n];
        for (int i = 0; i < n; i++) outp[n - 1 - i] = (byte)(v >> (8 * i));
        return outp;
    }

    private static byte[] Be8(ulong v)
    {
        byte[] outp = new byte[8];
        for (int i = 0; i < 8; i++) outp[7 - i] = (byte)(v >> (8 * i));
        return outp;
    }
}
