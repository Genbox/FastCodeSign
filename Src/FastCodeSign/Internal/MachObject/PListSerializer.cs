using System.Buffers;
using System.Globalization;
using System.Text;
using System.Xml;

namespace Genbox.FastCodeSign.Internal.MachObject;

internal static class PListSerializer
{
    // Containers are read recursively, so deeper nesting could overflow the stack
    private const int MaximumDepth = 128;

    internal static byte[] Serialize(IDictionary<string, object> values)
    {
        using MemoryStream stream = new MemoryStream();
        Serialize(values, stream);
        return stream.ToArray();
    }

    // See https://developer.apple.com/library/archive/documentation/Cocoa/Conceptual/PropertyLists/AboutPropertyLists/AboutPropertyLists.html

    // This is a simple property list serializer with certain limitations:
    // - Only support the data types needed for code signatures
    // - Only support limited types within arrays

    /// <summary>
    /// Writes the property list exactly as CoreFoundation's XML writer does (_CFGenerateXMLPropertyListToData in CFPropertyList.c), which codesign uses for the
    /// resource seal: tab indents, dictionary keys sorted in code unit order, "&lt;true/&gt;", empty containers as "&lt;dict/&gt;", base64 data on lines of its
    /// own, and only &amp;, &lt; and &gt; escaped. The seal is hashed into the CodeDirectory, so the bytes, not only the values, decide whether a bundle signed by
    /// FastCodeSign is identical to one signed by codesign. An <see cref="OrderedDictionary{TKey,TValue}" /> keeps its own order, for a file that codesign embeds
    /// as it is given, such as the entitlements.
    /// </summary>
    internal static void Serialize(IDictionary<string, object> dict, Stream stream)
    {
        StringBuilder sb = new StringBuilder();
        sb.Append("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");

        // The DTD system identifier is a fixed identifier defined by Apple's plist format, not a URL that is fetched.
        sb.Append("<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n");
        sb.Append("<plist version=\"1.0\">\n");
        WriteValue(sb, dict, 0);
        sb.Append("</plist>\n");

        byte[] bytes = Encoding.UTF8.GetBytes(sb.ToString());
        stream.Write(bytes, 0, bytes.Length);
    }

    internal static unsafe Dictionary<string, object> Deserialize(ReadOnlySpan<byte> buffer)
    {
        // There is no span API for XmlReader, so we UnmanagedMemoryStream to avoid copying the buffer
        fixed (byte* p = buffer)
        {
            using UnmanagedMemoryStream ms = new UnmanagedMemoryStream(p, buffer.Length);
            using XmlReader reader = XmlReader.Create(ms, new XmlReaderSettings
            {
                DtdProcessing = DtdProcessing.Ignore, // don't fetch Apple DTD
                XmlResolver = null,
                IgnoreComments = true,
                IgnoreProcessingInstructions = true,
                IgnoreWhitespace = true
            });

            reader.MoveToContent();
            reader.ReadStartElement("plist");

            Dictionary<string, object> root = ReadDict(reader, 0);

            reader.ReadEndElement(); // </plist>
            return root;
        }
    }

    private static object ReadValue(XmlReader reader, int depth)
    {
        if (depth > MaximumDepth)
            throw new InvalidDataException("The property list is nested too deeply.");

        switch (reader.LocalName)
        {
            case "string":
                return reader.ReadElementContentAsString();

            case "integer":
                return XmlConvert.ToInt64(reader.ReadElementContentAsString("integer", ""));

            case "true":
                reader.Skip(); // <true/> or <true></true>
                return true;

            case "false":
                reader.Skip(); // <false/> or <false></false>
                return false;

            case "array":
                return ReadArray(reader, depth);

            case "data":
                return ReadData(reader);

            case "dict":
                return ReadDict(reader, depth);

            case "real":
                // XML plist real → IEEE-754; parse as double
                // Use XmlConvert for predictable, culture-invariant parsing.
                return XmlConvert.ToDouble(reader.ReadElementContentAsString("real", ""));

            default:
                throw new InvalidDataException($"Unsupported plist value element: <{reader.LocalName}>.");
        }
    }

    private static Dictionary<string, object> ReadDict(XmlReader reader, int depth)
    {
        bool isEmpty = reader.IsEmptyElement;
        reader.ReadStartElement("dict");

        Dictionary<string, object> dict = new Dictionary<string, object>(StringComparer.Ordinal);
        if (isEmpty)
            return dict;

        // Dict is a sequence of key/value pairs
        while (!(reader.NodeType == XmlNodeType.EndElement && reader.LocalName == "dict"))
        {
            if (reader.LocalName != "key")
                throw new InvalidDataException("Invalid XML: Key was not found");

            string key = reader.ReadElementContentAsString();

            if (reader.NodeType != XmlNodeType.Element)
                throw new InvalidDataException("Invalid XML: Value element was not found");

            dict[key] = ReadValue(reader, depth + 1);
        }

        reader.ReadEndElement(); // </dict>
        return dict;
    }

    private static byte[] ReadData(XmlReader reader)
    {
        // Apple's tools write empty values as self-closing elements, such as <data/>
        bool isEmpty = reader.IsEmptyElement;
        reader.ReadStartElement("data");

        if (isEmpty)
            return [];

        ArrayPool<byte> pool = ArrayPool<byte>.Shared;
        byte[] rented = pool.Rent(4096);
        int total = 0;

        while (true)
        {
            if (rented.Length - total < 1024)
            {
                byte[] bigger = pool.Rent(rented.Length * 2);
                Buffer.BlockCopy(rented, 0, bigger, 0, total);
                pool.Return(rented);
                rented = bigger;
            }

            int read = reader.ReadContentAsBase64(rented, total, rented.Length - total);
            if (read == 0)
                break;

            total += read;
        }

        reader.ReadEndElement(); // </data>

        byte[] result = new byte[total];
        Buffer.BlockCopy(rented, 0, result, 0, total);
        pool.Return(rented);
        return result;
    }

    private static object[] ReadArray(XmlReader reader, int depth)
    {
        bool isEmpty = reader.IsEmptyElement;
        reader.ReadStartElement("array");

        if (isEmpty)
            return [];

        List<object> list = new List<object>();

        while (reader.NodeType == XmlNodeType.Element)
            list.Add(ReadValue(reader, depth + 1));

        reader.ReadEndElement(); // </array>
        return list.Count == 0 ? [] : list.ToArray();
    }

    private static void WriteValue(StringBuilder sb, object value, int indent)
    {
        sb.Append('\t', indent);

        switch (value)
        {
            case string strVal:
                sb.Append("<string>");
                AppendEscaped(sb, strVal);
                sb.Append("</string>\n");
                break;

            case sbyte or byte or short or ushort or int or uint or long or ulong:
                sb.Append("<integer>").Append(Convert.ToString(value, NumberFormatInfo.InvariantInfo)).Append("</integer>\n");
                break;

            case bool boolVal:
                sb.Append(boolVal ? "<true/>\n" : "<false/>\n");
                break;

            case byte[] byteArrVal:
                sb.Append("<data>\n");
                AppendBase64(sb, byteArrVal, indent);
                sb.Append('\t', indent).Append("</data>\n");
                break;

            case object[] objArrVal:
                WriteArray(sb, objArrVal, indent);
                break;

            case OrderedDictionary<string, object> orderedVal:
                WriteDictionary(sb, orderedVal, indent);
                break;

            case Dictionary<string, object> dictVal:
                // CFStringCompare without options orders by UTF-16 code unit
                WriteDictionary(sb, dictVal.OrderBy(x => x.Key, StringComparer.Ordinal).ToArray(), indent);
                break;

            case double doubleVal:
                sb.Append("<real>").Append(FormatReal(doubleVal)).Append("</real>\n");
                break;

            case float floatVal:
                sb.Append("<real>").Append(FormatReal(floatVal)).Append("</real>\n");
                break;

            default:
                throw new InvalidOperationException($"Unsupported data type: {value.GetType().Name}");
        }
    }

    private static void WriteDictionary(StringBuilder sb, IReadOnlyCollection<KeyValuePair<string, object>> pairs, int indent)
    {
        if (pairs.Count == 0)
        {
            sb.Append("<dict/>\n");
            return;
        }

        sb.Append("<dict>\n");

        foreach (KeyValuePair<string, object> pair in pairs)
        {
            sb.Append('\t', indent + 1).Append("<key>");
            AppendEscaped(sb, pair.Key);
            sb.Append("</key>\n");
            WriteValue(sb, pair.Value, indent + 1);
        }

        sb.Append('\t', indent).Append("</dict>\n");
    }

    private static void WriteArray(StringBuilder sb, object[] items, int indent)
    {
        if (items.Length == 0)
        {
            sb.Append("<array/>\n");
            return;
        }

        sb.Append("<array>\n");

        foreach (object item in items)
            WriteValue(sb, item, indent + 1);

        sb.Append('\t', indent).Append("</array>\n");
    }

    private static void AppendEscaped(StringBuilder sb, string value)
    {
        foreach (char c in value)
        {
            switch (c)
            {
                case '<':
                    sb.Append("&lt;");
                    break;
                case '>':
                    sb.Append("&gt;");
                    break;
                case '&':
                    sb.Append("&amp;");
                    break;
                default:
                    sb.Append(c);
                    break;
            }
        }
    }

    /// <summary>
    /// Base64 as _XMLPlistAppendDataUsingBase64 writes it: each line is indented like the data element, but by at most 8 tabs, and ends once it holds 76
    /// characters less 8 for each of those tabs. A line is checked after each input byte, and the third byte of a group adds two characters, so a line can be one character longer.
    /// </summary>
    private static void AppendBase64(StringBuilder sb, byte[] data, int indent)
    {
        const string table = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        indent = Math.Min(indent, 8); // The lines, unlike the element, are never indented more than 8 tabs
        int width = 76 - (8 * indent);
        StringBuilder line = new StringBuilder();

        for (int i = 0; i < data.Length; i++)
        {
            switch (i % 3)
            {
                case 0:
                    line.Append(table[(data[i] >> 2) & 0x3F]);
                    break;
                case 1:
                    line.Append(table[(((data[i - 1] << 8) | data[i]) >> 4) & 0x3F]);
                    break;
                default:
                    line.Append(table[(((data[i - 1] << 8) | data[i]) >> 6) & 0x3F]);
                    line.Append(table[data[i] & 0x3F]);
                    break;
            }

            if (line.Length >= width)
            {
                sb.Append('\t', indent).Append(line).Append('\n');
                line.Clear();
            }
        }

        switch (data.Length % 3)
        {
            case 1:
                line.Append(table[(data[^1] << 4) & 0x30]).Append("==");
                break;
            case 2:
                line.Append(table[(data[^1] << 2) & 0x3C]).Append('=');
                break;
        }

        if (line.Length > 0)
            sb.Append('\t', indent).Append(line).Append('\n');
    }

    // __CFNumberCopyFormattingDescriptionAsFloat64: "%.*g" with DBL_DIG + 2 digits, and words for zero and the special values
    private static string FormatReal(double value)
    {
        if (double.IsNaN(value))
            return "nan";

        if (double.IsInfinity(value))
            return value > 0 ? "+infinity" : "-infinity";

        if (value == 0)
            return "0.0";

        return value.ToString("G17", NumberFormatInfo.InvariantInfo).Replace('E', 'e');
    }
}