using System.Buffers.Binary;
using System.Text;
using Genbox.FastCodeSign.Handlers;
using Genbox.FastCodeSign.MachObjects;
using Genbox.FastCodeSign.Models;
using Genbox.FastCodeSign.Tests.Code;

namespace Genbox.FastCodeSign.Tests;

public class LaunchConstraintTests
{
    private static readonly SignOptions AdHoc = new SignOptions { Certificate = null };

    // codesign -s - --launch-constraint-self on a plist of {signing-identifier: com.foo, team-identifier: ABCDE12345}
    private const string CodesignBlob = "fade818100000078706e020101b06930090c046363617402010030090c04636f6d7002010130460c0472657173b03e301d0c127369676e696e672d6964656e7469666965720c07636f6d2e666f6f301d0c0f7465616d2d6964656e7469666965720c0a4142434445313233343530090c0476657273020101";

    private static byte[] Sign(MachObjectFormatOptions options)
        => CodeSign.SignData(File.ReadAllBytes(Path.Combine(Constants.FilesDir, "Unsigned/MachO/macho_unsigned.dat")), AdHoc, options, "macho_unsigned", true).ToArray();

    private static LaunchConstraint Team() => new LaunchConstraint(new Dictionary<string, object>(StringComparer.Ordinal)
    {
        ["team-identifier"] = "ABCDE12345",
        ["signing-identifier"] = "com.foo"
    });

    [Fact]
    public void ConstraintIsEncodedAsCodesignEncodesIt()
    {
        byte[] signed = Sign(new MachObjectFormatOptions { Identifier = "macho_unsigned", LaunchConstraintSelf = Team() });
        Assert.True(signed.AsSpan().IndexOf(Convert.FromHexString(CodesignBlob)) >= 0);
    }

    [Fact]
    public void PropertyListIsEncodedAsCodesignEncodesIt()
    {
        const string plist = """
                             <?xml version="1.0" encoding="UTF-8"?>
                             <plist version="1.0"><dict><key>team-identifier</key><string>ABCDE12345</string><key>signing-identifier</key><string>com.foo</string></dict></plist>
                             """;

        byte[] signed = Sign(new MachObjectFormatOptions { Identifier = "macho_unsigned", LaunchConstraintParent = LaunchConstraint.FromPropertyList(Encoding.UTF8.GetBytes(plist)) });
        Assert.True(signed.AsSpan().IndexOf(Convert.FromHexString(CodesignBlob)) >= 0);
    }

    [Fact]
    public void LibraryConstraintTakesTheLastSpecialSlot()
    {
        byte[] signed = Sign(new MachObjectFormatOptions { Identifier = "macho_unsigned", LibraryConstraint = Team() });

        int cd = signed.AsSpan().IndexOf((ReadOnlySpan<byte>)[0xfa, 0xde, 0x0c, 0x02]);
        Assert.Equal(11U, BinaryPrimitives.ReadUInt32BigEndian(signed.AsSpan(cd + 24)));
        Assert.Equal(SignatureIntegrityStatus.Valid, CodeSignProvider.FromData(signed, null, "macho_unsigned", true).VerifySignature().IntegrityStatus);
    }

    [Fact]
    public void ChangedConstraintBreaksTheSignature()
    {
        byte[] signed = Sign(new MachObjectFormatOptions { Identifier = "macho_unsigned", LaunchConstraintSelf = Team() });
        int index = signed.AsSpan().IndexOf("ABCDE12345"u8);
        signed[index] = (byte)'X';

        Assert.Equal(SignatureIntegrityStatus.Invalid, CodeSignProvider.FromData(signed, null, "macho_unsigned", true).VerifySignature().IntegrityStatus);
    }

    [Fact]
    public void NestedValuesAreEncoded()
    {
        // $or: { team-identifier, signing-identifier: { $in: [a, b] } }, as codesign encodes it
        LaunchConstraint constraint = new LaunchConstraint(new Dictionary<string, object>(StringComparer.Ordinal)
        {
            ["$or"] = new Dictionary<string, object>(StringComparer.Ordinal) { ["signing-identifier"] = new Dictionary<string, object>(StringComparer.Ordinal) { ["$in"] = new object[] { "a", "b" } } },
            ["cdhash"] = new byte[] { 0, 1, 2, 3, 4 },
            ["is-init-proc"] = true,
            ["launch-type"] = 0
        });

        byte[] signed = Sign(new MachObjectFormatOptions { Identifier = "macho_unsigned", LaunchConstraintSelf = constraint });
        Assert.True(signed.AsSpan().IndexOf(Convert.FromHexString("300f0c0663646861736804050001020304")) >= 0);
        Assert.True(signed.AsSpan().IndexOf(Convert.FromHexString("30110c0c69732d696e69742d70726f630101ff")) >= 0);
        Assert.True(signed.AsSpan().IndexOf(Convert.FromHexString("30250c127369676e696e672d6964656e746966696572b00f300d0c0324696e30060c01610c0162")) >= 0);
    }

    [Fact]
    public void UnsupportedValuesAreRefused()
        => Assert.Throws<InvalidOperationException>(() => new LaunchConstraint(new Dictionary<string, object>(StringComparer.Ordinal) { ["launch-type"] = 1.5 }));
}
