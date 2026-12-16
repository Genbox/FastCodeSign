using System.Text;
using Genbox.FastCodeSign.Internal.MachObject;
using Genbox.FastCodeSign.Tests.Code;

namespace Genbox.FastCodeSign.Tests;

public class PListSerializerTests
{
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

    private static readonly string[] _stringArray = ["string1", "string2"];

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

    [Fact]
    public void DeserializeEmptyElements()
    {
        // CFPropertyList, plutil and Xcode write empty values as self-closing elements
        byte[] data = Encoding.UTF8.GetBytes("""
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
                                             """);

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
}