using System.Buffers.Binary;
using System.Text;
using Genbox.FastCodeSign.MachObjects;

namespace Genbox.FastCodeSign.Tests;

public class EntitlementsTests
{
    private static Entitlements CreateEntitlements()
    {
        Entitlements entitlements = new Entitlements();
        entitlements.Add("com.apple.security.app-sandbox", true);
        return entitlements;
    }

    [Fact]
    public void EncodeAsDer_EncodesStringArrayAsSequence()
    {
        Entitlements entitlements = new Entitlements();
        string[] values = ["a", "b"];
        entitlements.Add("key", values);

        byte[] blob = entitlements.EncodeAsDer();

        byte[] expected =
        [
            0x70, 0x14, 0x02, 0x01, 0x01, 0xB0, 0x0F,
            0x30, 0x0D, 0x0C, 0x03, (byte)'k', (byte)'e', (byte)'y', 0x30, 0x06, 0x0C, 0x01, (byte)'a', 0x0C, 0x01, (byte)'b'
        ];

        Assert.Equal(expected, blob.AsSpan(8).ToArray());
    }

    [Fact]
    public void EncodeAsDer_WritesBlobLength()
    {
        byte[] blob = CreateEntitlements().EncodeAsDer();
        Assert.Equal((uint)blob.Length, BinaryPrimitives.ReadUInt32BigEndian(blob.AsSpan(4)));
    }

    [Fact]
    public void EncodeAsDer_WritesCoreEntitlementsFormatWithSortedKeys()
    {
        Entitlements entitlements = new Entitlements();
        entitlements.Add("key3", 42);
        entitlements.Add("key", false);
        entitlements.Add("key2", true);

        byte[] blob = entitlements.EncodeAsDer();

        // [APPLICATION 16] { INTEGER 1, [CONTEXT 16] { SEQUENCE { "key", false }, SEQUENCE { "key2", true }, SEQUENCE { "key3", 42 } } }
        byte[] expected =
        [
            0x70, 0x25, 0x02, 0x01, 0x01, 0xB0, 0x20,
            0x30, 0x08, 0x0C, 0x03, (byte)'k', (byte)'e', (byte)'y', 0x01, 0x01, 0x00,
            0x30, 0x09, 0x0C, 0x04, (byte)'k', (byte)'e', (byte)'y', (byte)'2', 0x01, 0x01, 0xFF,
            0x30, 0x09, 0x0C, 0x04, (byte)'k', (byte)'e', (byte)'y', (byte)'3', 0x02, 0x01, 0x2A
        ];

        Assert.Equal(0xFADE7172u, BinaryPrimitives.ReadUInt32BigEndian(blob));
        Assert.Equal(expected, blob.AsSpan(8).ToArray());
    }

    /// <summary>codesign embeds the entitlements file as given, so the XML keeps the keys in the order they were added, also after one is removed.</summary>
    [Fact]
    public void EncodeAsXml_KeepsInsertionOrder()
    {
        Entitlements entitlements = new Entitlements();
        entitlements.Add("z.last", true);
        entitlements.Add("b.removed", true);
        entitlements.Add("a.first", "value");
        entitlements.Remove("b.removed");
        entitlements.Add("m.added", true);

        string xml = Encoding.UTF8.GetString(entitlements.EncodeAsXml().AsSpan(8));
        Assert.Equal("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\">\n<dict>\n\t<key>z.last</key>\n\t<true/>\n\t<key>a.first</key>\n\t<string>value</string>\n\t<key>m.added</key>\n\t<true/>\n</dict>\n</plist>\n", xml);
    }

    [Fact]
    public void EncodeAsXml_WritesBlobLength()
    {
        byte[] blob = CreateEntitlements().EncodeAsXml();
        Assert.Equal((uint)blob.Length, BinaryPrimitives.ReadUInt32BigEndian(blob.AsSpan(4)));
    }
}