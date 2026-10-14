// SPDX-FileCopyrightText: 2026 AERE Network
// SPDX-License-Identifier: LGPL-3.0-only
//
// QBFT (Hyperledger Besu IBFT 2.0 / EEA QBFT) canonical block-hash rule.
//
// In QBFT the canonical block hash (the value carried as a child's parentHash and
// used for all block-tree linkage) is computed over a SEAL-STRIPPED header: the
// extraData has its committed-seals list emptied AND its round field set to 0
// before the header RLP is keccak-hashed. The committed seals are consensus
// signatures that are appended AFTER the hash is fixed, so they are not part of
// the block identity - exactly like Clique's seal is excluded from its SealHash.
//
// This helper is self-contained (no dependency on any AERE assembly) so it can be
// called from Nethermind.Crypto.BlockHeaderExtensions without introducing a
// project cycle. It only transforms the extraData bytes; the surrounding header
// RLP is produced by Nethermind's own HeaderDecoder, so a match against the live
// chain hash is genuine cross-client (Nethermind serializer) agreement.

using System;

namespace Nethermind.Serialization.Rlp
{
    public static class AereQbftHeaderHashing
    {
        /// <summary>
        /// If <paramref name="extraData"/> is a QBFT extraData (RLP list of 5:
        /// [vanity(32), validators(list), vote, round(scalar), committedSeals(list)]),
        /// produce the seal-stripped, round=0 variant used for the canonical block
        /// hash and return true. Otherwise return false and leave a null out value.
        /// </summary>
        public static bool TryStripSeals(byte[]? extraData, out byte[] stripped)
        {
            stripped = Array.Empty<byte>();
            if (extraData is null || extraData.Length == 0) return false;

            try
            {
                int pos = 0;
                if (!ReadListHeader(extraData, ref pos, out int payloadEnd)) return false;

                // Item 0: vanity, must be a 32-byte string.
                if (!ReadItem(extraData, ref pos, out int i0Start, out int i0Len, out bool i0IsList)) return false;
                if (i0IsList) return false;
                // enforce 32-byte vanity (content length)
                int i0ContentLen = ContentLength(extraData, i0Start, i0Len);
                if (i0ContentLen != 32) return false;

                // Item 1: validators, must be a list.
                if (!ReadItem(extraData, ref pos, out int i1Start, out int i1Len, out bool i1IsList)) return false;
                if (!i1IsList) return false;

                // Item 2: vote (list or empty-list). Keep raw.
                if (!ReadItem(extraData, ref pos, out int i2Start, out int i2Len, out bool _)) return false;

                // Item 3: round scalar (string). We drop it -> 0x80.
                if (!ReadItem(extraData, ref pos, out int _, out int _, out bool i3IsList)) return false;
                if (i3IsList) return false;

                // Item 4: committed seals, must be a list. We drop it -> empty list 0xc0.
                if (!ReadItem(extraData, ref pos, out int _, out int _, out bool i4IsList)) return false;
                if (!i4IsList) return false;

                // Item 5 (element 6): AERE Ancora V2 Falcon certificate, OPTIONAL.
                // It is never under keccak: Besu computes the hash from a re-encode of
                // the decoded extraData and drops it, so we accept it and drop it too.
                // Refusing it here is what makes this client diverge at the anchor
                // activation height. What binds the certificate to the hash is the
                // 32-byte digest D in vanityData (item 0), which is already covered.
                if (pos != payloadEnd)
                {
                    if (!ReadItem(extraData, ref pos, out int _, out int _, out bool i5IsList)) return false;
                    if (!i5IsList) return false;
                }

                // Item 6 (element 7): AERE AIP-22 stage 5 (2026-09-23), the proposer's post-quantum seal
                // [index, signature], OPTIONAL and only after item 5 (written as an empty list when the header
                // carries no certificate). Outside every hash exactly like item 5, so it is dropped the same way;
                // refusing it here would give this client another block hash for every header from H_hdr.
                if (pos != payloadEnd)
                {
                    if (!ReadItem(extraData, ref pos, out int _, out int _, out bool i6IsList)) return false;
                    if (!i6IsList) return false;
                }

                if (pos != payloadEnd) return false; // at most seven items, no trailing

                // Re-emit: [ raw(item0), raw(item1), raw(item2), 0x80 (round=0), 0xc0 (no seals) ]
                int newPayloadLen = i0Len + i1Len + i2Len + 1 /*0x80*/ + 1 /*0xc0*/;
                byte[] outBuf = new byte[ListHeaderLength(newPayloadLen) + newPayloadLen];
                int w = WriteListHeader(outBuf, 0, newPayloadLen);
                Buffer.BlockCopy(extraData, i0Start, outBuf, w, i0Len); w += i0Len;
                Buffer.BlockCopy(extraData, i1Start, outBuf, w, i1Len); w += i1Len;
                Buffer.BlockCopy(extraData, i2Start, outBuf, w, i2Len); w += i2Len;
                outBuf[w++] = 0x80; // round = 0
                outBuf[w++] = 0xc0; // committed seals = empty list

                stripped = outBuf;
                return true;
            }
            catch
            {
                return false;
            }
        }

        // Reads the top-level list header; sets pos to payload start, out payloadEnd = end of payload.
        private static bool ReadListHeader(byte[] d, ref int pos, out int payloadEnd)
        {
            payloadEnd = 0;
            if (pos >= d.Length) return false;
            int prefix = d[pos];
            if (prefix < 0xc0) return false; // not a list
            if (prefix < 0xf8)
            {
                int len = prefix - 0xc0;
                pos += 1;
                payloadEnd = pos + len;
            }
            else
            {
                int lenOfLen = prefix - 0xf7;
                pos += 1;
                if (pos + lenOfLen > d.Length) return false;
                int len = (int)ReadLen(d, pos, lenOfLen);
                pos += lenOfLen;
                payloadEnd = pos + len;
            }
            return payloadEnd <= d.Length;
        }

        // Reads one item; returns its FULL encoding range [start,start+len) and whether it is a list.
        private static bool ReadItem(byte[] d, ref int pos, out int start, out int len, out bool isList)
        {
            start = pos; len = 0; isList = false;
            if (pos >= d.Length) return false;
            int prefix = d[pos];
            if (prefix < 0x80) { len = 1; pos += 1; return true; }              // single byte
            if (prefix < 0xb8) { int l = prefix - 0x80; len = 1 + l; pos += len; return pos <= d.Length; }
            if (prefix < 0xc0)
            {
                int lol = prefix - 0xb7;
                int l = (int)ReadLen(d, pos + 1, lol);
                len = 1 + lol + l; pos += len; return pos <= d.Length;
            }
            isList = true;
            if (prefix < 0xf8) { int l = prefix - 0xc0; len = 1 + l; pos += len; return pos <= d.Length; }
            int lol2 = prefix - 0xf7;
            int l2 = (int)ReadLen(d, pos + 1, lol2);
            len = 1 + lol2 + l2; pos += len; return pos <= d.Length;
        }

        private static int ContentLength(byte[] d, int start, int fullLen)
        {
            int prefix = d[start];
            if (prefix < 0x80) return 1;
            if (prefix < 0xb8) return prefix - 0x80;
            if (prefix < 0xc0) { int lol = prefix - 0xb7; return (int)ReadLen(d, start + 1, lol); }
            return fullLen; // lists: not needed here
        }

        private static long ReadLen(byte[] d, int pos, int lenOfLen)
        {
            long v = 0;
            for (int i = 0; i < lenOfLen; i++) v = (v << 8) | d[pos + i];
            return v;
        }

        private static int ListHeaderLength(int payloadLen) => payloadLen < 56 ? 1 : 1 + MinBytes(payloadLen);

        private static int WriteListHeader(byte[] buf, int at, int payloadLen)
        {
            if (payloadLen < 56) { buf[at] = (byte)(0xc0 + payloadLen); return at + 1; }
            int nb = MinBytes(payloadLen);
            buf[at] = (byte)(0xf7 + nb);
            for (int i = 0; i < nb; i++) buf[at + 1 + i] = (byte)(payloadLen >> (8 * (nb - 1 - i)));
            return at + 1 + nb;
        }

        private static int MinBytes(int v)
        {
            int n = 0;
            while (v > 0) { n++; v >>= 8; }
            return n == 0 ? 1 : n;
        }
    }
}
