using System.Text;
using Genbox.FastCodeSign.Internal.MachObject;
using Genbox.FastCodeSign.Tests.Code;

namespace Genbox.FastCodeSign.Tests;

public class PListSerializerTests
{
    private static readonly string[] _stringArray = ["string1", "string2"];

    [Theory]
    [InlineData("Discord-PList-CodeResources.dat")]
    [InlineData("Discord-PList-CodeResources-Empty.dat")]
    [InlineData("Discord-PList-Info.dat")]
    public async Task Deserialize(string resourceName)
    {
        string fullPath = Path.Combine(Constants.FilesDir, "Misc", "Plists", resourceName);

        Dictionary<string, object> obj = PListSerializer.Deserialize(await File.ReadAllBytesAsync(fullPath, TestContext.Current.CancellationToken));
        Assert.NotNull(obj);

        await Verify(obj)
              .UseFileName($"{nameof(Deserialize)}-{resourceName}")
              .UseDirectory("Verify/" + nameof(PListSerializerTests))
              .DisableDiff();
    }

    [Fact]
    public void DeserializeEmptyElements()
    {
        // CFPropertyList, plutil and Xcode write empty values as self-closing elements
        byte[] data = """
                      <?xml version="1.0" encoding="UTF-8"?>
                      <!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
                      <plist version="1.0">
                      <dict>
                      	<key>array</key><array/>
                      	<key>data</key><data/>
                      	<key>dict</key><dict/>
                      	<key>string</key><string/>
                      	<key>true</key><true></true>
                      	<key>false</key><false></false>
                      	<key>nested</key><array><array/><data/><dict/><string/></array>
                      	<key>dataLast</key><data></data>
                      	<key>arrayLast</key><array/>
                      </dict>
                      </plist>
                      """u8.ToArray();

        Dictionary<string, object> dict = PListSerializer.Deserialize(data);

        Assert.Empty((object[])dict["array"]);
        Assert.Empty((byte[])dict["data"]);
        Assert.Empty((Dictionary<string, object>)dict["dict"]);
        Assert.Equal(string.Empty, dict["string"]);
        Assert.True(dict["true"] is true);
        Assert.True(dict["false"] is false);
        Assert.Equal(4, ((object[])dict["nested"]).Length);
        Assert.Empty((byte[])dict["dataLast"]);
        Assert.Empty((object[])dict["arrayLast"]);
    }

    [Fact]
    public async Task SerializeAndDeserialize()
    {
        await using MemoryStream ms = new MemoryStream();
        PListSerializer.Serialize(new Dictionary<string, object>
        {
            { "string-test", "asd" }, // String support
            { "bool-test", true },
            { "float-test", 1.0f },
            { "double-test", 1.0d },
            { "byte-array-test", new byte[] { 1, 2, 3, 4 } },
            { "string-array-test", _stringArray },
            {
                "dict-test", new Dictionary<string, object>
                {
                    { "sub-dict-string-test", "value" },
                    { "sub-dict-bool-test", true }
                }
            }
        }, ms);

        byte[] data = ms.ToArray();

        await Verify(Encoding.UTF8.GetString(data))
              .UseFileName($"{nameof(SerializeAndDeserialize)}-Serialized")
              .UseDirectory("Verify/" + nameof(PListSerializerTests))
              .DisableDiff();

        Dictionary<string, object> dict = PListSerializer.Deserialize(data);

        await Verify(dict)
              .UseFileName($"{nameof(SerializeAndDeserialize)}-Deserialized")
              .UseDirectory("Verify/" + nameof(PListSerializerTests))
              .DisableDiff();
    }

    /// <summary>
    /// The snapshot is what plutil -convert xml1 (CoreFoundation's XML writer, which codesign uses for the resource seal) writes for this plist, so the bytes are
    /// Apple's: tab indents, keys in code unit order, escaping, real formatting, empty containers and base64 lines that get shorter with each indent.
    /// </summary>
    [Fact]
    public async Task SerializeLikeCoreFoundation()
    {
        byte[] bytes = Enumerable.Range(0, 100).Select(x => unchecked((byte)(x * 7))).ToArray();
        Dictionary<string, object> nested = new Dictionary<string, object>(StringComparer.Ordinal) { { "data", bytes } };

        for (int depth = 0; depth < 10; depth++)
            nested = new Dictionary<string, object>(StringComparer.Ordinal) { { "data", bytes[..(depth * 11)] }, { "deeper", nested } };

        Dictionary<string, object> values = new Dictionary<string, object>(StringComparer.Ordinal)
        {
            { "nested", nested },
            { "escaped <&> \"quoted\" 'single'", "value <&> \"quoted\" 'single'" },
            { "a", 1 },
            { "B", -2L },
            { "é", "é中" },
            { "Z", ulong.MaxValue },
            { "empty dict", new Dictionary<string, object>(StringComparer.Ordinal) },
            { "empty array", Array.Empty<object>() },
            { "empty data", Array.Empty<byte>() },
            { "empty string", "" },
            { "reals", new object[] { 0d, 0.5d, 0.1d, 1000d, -2.5d, 1e20d, 1.0f / 3 } },
            { "false", false }
        };

        await Verify(Encoding.UTF8.GetString(PListSerializer.Serialize(values)))
              .UseFileName(nameof(SerializeLikeCoreFoundation))
              .UseDirectory("Verify/" + nameof(PListSerializerTests))
              .DisableDiff();
    }

    // Without a limit, the recursion ends the process
    [Theory]
    [InlineData("<dict><key>a</key>", "</dict>", "<dict/>")]
    [InlineData("<array>", "</array>", "<array/>")]
    public void DeeplyNestedValuesAreRejected(string open, string close, string inner)
    {
        Dictionary<string, object> values = PListSerializer.Deserialize(Nest(100));
        Assert.Single(values);
        Assert.Throws<InvalidDataException>(() => PListSerializer.Deserialize(Nest(1000)));

        byte[] Nest(int depth) => System.Text.Encoding.UTF8.GetBytes("<plist version=\"1.0\"><dict><key>a</key>" + string.Concat(Enumerable.Repeat(open, depth)) + inner + string.Concat(Enumerable.Repeat(close, depth)) + "</dict></plist>");
    }
}