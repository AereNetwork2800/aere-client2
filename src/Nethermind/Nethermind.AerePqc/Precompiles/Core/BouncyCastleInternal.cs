// Access to BouncyCastle's FIPS-204 / FIPS-205 INTERNAL verify entry points.
//
// The AERE precompiles bind to the *internal* interfaces:
//   ML-DSA-44  : FIPS-204 Verify_internal (Algorithm 8)  -> message is M', no
//                external 0x00||len(ctx)||ctx domain prefix.
//   SLH-DSA-128s: FIPS-205 slh_verify_internal (Algorithm 20) -> message hashed
//                directly, again with no context prefix.
//
// BouncyCastle's public MLDsaSigner / SlhDsaSigner apply the FIPS EXTERNAL
// interface (they prepend the empty-context domain separator 0x00||0x00), which
// does NOT match the on-chain precompiles or the NIST ACVP *internal* vectors.
// BouncyCastle DOES implement the internal interface, but exposes it only as an
// assembly-internal method on the public-key parameter classes:
//
//   bool MLDsaPublicKeyParameters.VerifyInternal(byte[] msg, int off, int len, byte[] sig)
//   bool SlhDsaPublicKeyParameters.VerifyInternal(byte[] msg, int off, int len, byte[] sig)
//
// We reach them by reflection. This mirrors how the Besu Java fork drives the
// same BouncyCastle internal path. The MethodInfo handles are resolved once and
// cached; if a future BouncyCastle drops these methods, construction fails loudly
// rather than silently changing consensus behaviour.

using System;
using System.Reflection;
using Org.BouncyCastle.Crypto.Parameters;

namespace Nethermind.AerePqc;

internal static class BouncyCastleInternal
{
    private static readonly MethodInfo MlDsaVerifyInternalMethod =
        ResolveVerifyInternal(typeof(MLDsaPublicKeyParameters));

    private static readonly MethodInfo SlhDsaVerifyInternalMethod =
        ResolveVerifyInternal(typeof(SlhDsaPublicKeyParameters));

    private static MethodInfo ResolveVerifyInternal(Type paramType)
    {
        MethodInfo? m = paramType.GetMethod(
            "VerifyInternal",
            BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance,
            binder: null,
            types: new[] { typeof(byte[]), typeof(int), typeof(int), typeof(byte[]) },
            modifiers: null);

        if (m == null || m.ReturnType != typeof(bool))
        {
            throw new InvalidOperationException(
                $"BouncyCastle {paramType.Name}.VerifyInternal(byte[],int,int,byte[]) not found. " +
                "The installed BouncyCastle.Cryptography version does not expose the FIPS " +
                "internal verify interface this precompile requires.");
        }

        return m;
    }

    internal static bool MlDsaVerifyInternal(MLDsaPublicKeyParameters pub, byte[] msg, byte[] sig)
    {
        object? r = MlDsaVerifyInternalMethod.Invoke(pub, new object[] { msg, 0, msg.Length, sig });
        return r is bool b && b;
    }

    internal static bool SlhDsaVerifyInternal(SlhDsaPublicKeyParameters pub, byte[] msg, byte[] sig)
    {
        object? r = SlhDsaVerifyInternalMethod.Invoke(pub, new object[] { msg, 0, msg.Length, sig });
        return r is bool b && b;
    }
}
