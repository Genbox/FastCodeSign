using System.Buffers.Binary;
using Genbox.FastCodeSign.MachObjects;

namespace Genbox.FastCodeSign.Tests;

public class EntitlementsTests
{
    [Fact]
    public void EncodeAsXml_WritesBlobLength()
    {
        byte[] blob = CreateEntitlements().EncodeAsXml();
        Assert.Equal((uint)blob.Length, BinaryPrimitives.ReadUInt32BigEndian(blob.AsSpan(4)));
    }

    [Fact]
    public void EncodeAsDer_WritesBlobLength()
    {
        byte[] blob = CreateEntitlements().EncodeAsDer();
        Assert.Equal((uint)blob.Length, BinaryPrimitives.ReadUInt32BigEndian(blob.AsSpan(4)));
    }

    private static Entitlements CreateEntitlements()
    {
        Entitlements entitlements = new Entitlements();
        entitlements.Add("com.apple.security.app-sandbox", true);
        return entitlements;
    }
}
