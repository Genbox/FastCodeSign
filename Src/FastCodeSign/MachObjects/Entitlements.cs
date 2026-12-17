using System.Formats.Asn1;
using System.Text;
using Genbox.FastCodeSign.Internal.MachObject;
using Genbox.FastCodeSign.Internal.MachObject.Headers.Enums;

namespace Genbox.FastCodeSign.MachObjects;

public class Entitlements
{
    // codesign embeds the entitlements file as it is given, so the XML keeps the keys in the order they were added
    private readonly OrderedDictionary<string, object> _values = new OrderedDictionary<string, object>(StringComparer.Ordinal);

    public bool Contains(string identifier) => _values.ContainsKey(identifier);

    internal bool IsEnabled(string identifier) => _values.TryGetValue(identifier, out object? value) && value is true;

    /// <summary>Adds an entitlement. The XML entitlements list the keys in the order they were added, as codesign embeds an entitlements file as it is given.</summary>
    public void Add(string identifier, object value)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(identifier);
        ArgumentNullException.ThrowIfNull(value);

        if (value is not (bool or string or string[] or int))
            throw new ArgumentException("Invalid entitlement value type: " + value.GetType().Name, nameof(value));

        _values.Add(identifier, value);
    }

    public void Remove(string identifier) => _values.Remove(identifier);

    public byte[] EncodeAsXml()
    {
        if (_values.Count == 0)
            return [];

        Span<byte> xmlBytes;

        using (MemoryStream ms = new MemoryStream())
        {
            PListSerializer.Serialize(_values, ms);
            xmlBytes = ms.GetBuffer().AsSpan(0, (int)ms.Length);
        }

        byte[] buffer = new byte[8 + xmlBytes.Length];
        WriteUInt32BigEndian(buffer, (uint)CsMagic.Entitlements);
        WriteUInt32BigEndian(buffer.AsSpan(4), (uint)buffer.Length);
        xmlBytes.CopyTo(buffer.AsSpan(8, xmlBytes.Length));

        return buffer;
    }

    public byte[] EncodeAsDer()
    {
        if (_values.Count == 0)
            return [];

        // CoreEntitlements format: [APPLICATION 16] { INTEGER 1, [CONTEXT 16] { SEQUENCE { UTF8String key, value }, ... } }
        // Dictionary entries are sorted by the UTF-8 bytes of their key, as CoreEntitlements looks keys up with a binary search.
        AsnWriter writer = new AsnWriter(AsnEncodingRules.DER);

        using (writer.PushSequence(new Asn1Tag(TagClass.Application, 16, true)))
        {
            writer.WriteInteger(1);

            using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 16, true)))
            {
                foreach (KeyValuePair<string, object> pair in _values.OrderBy(x => Encoding.UTF8.GetBytes(x.Key), Utf8KeyComparer.Instance))
                {
                    using (writer.PushSequence())
                    {
                        writer.WriteCharacterString(UniversalTagNumber.UTF8String, pair.Key);

                        switch (pair.Value)
                        {
                            case int number:
                                writer.WriteInteger(number);
                                break;
                            case string str:
                                writer.WriteCharacterString(UniversalTagNumber.UTF8String, str);
                                break;
                            case string[] array:
                                using (writer.PushSequence())
                                {
                                    foreach (string item in array)
                                        writer.WriteCharacterString(UniversalTagNumber.UTF8String, item);
                                }

                                break;
                            case bool boolean:
                                writer.WriteBoolean(boolean);
                                break;
                            default:
                                throw new InvalidOperationException("Unsupported entitlement type: " + pair.Value.GetType().Name);
                        }
                    }
                }
            }
        }

        byte[] asn1Bytes = writer.Encode();

        byte[] buffer = new byte[8 + asn1Bytes.Length];
        WriteUInt32BigEndian(buffer, (uint)CsMagic.EntitlementsDer);
        WriteUInt32BigEndian(buffer.AsSpan(4), (uint)buffer.Length);
        asn1Bytes.CopyTo(buffer.AsSpan(8, asn1Bytes.Length));

        return buffer;
    }

    private sealed class Utf8KeyComparer : IComparer<byte[]>
    {
        internal static readonly Utf8KeyComparer Instance = new Utf8KeyComparer();

        public int Compare(byte[]? x, byte[]? y) => x.AsSpan().SequenceCompareTo(y);
    }
}