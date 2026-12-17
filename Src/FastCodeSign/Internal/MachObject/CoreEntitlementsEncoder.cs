using System.Collections;
using System.Formats.Asn1;
using System.Text;

namespace Genbox.FastCodeSign.Internal.MachObject;

/// <summary>
/// The DER form of CoreEntitlements, used by DER entitlements and launch constraints: a dictionary is [CONTEXT 16] { SEQUENCE { UTF8String key, value }, ... }, an array
/// a SEQUENCE, data an OCTET STRING.
/// </summary>
internal static class CoreEntitlementsEncoder
{
    /// <summary>Writes [APPLICATION 16] { INTEGER 1, dictionary }.</summary>
    internal static void WriteDocument(AsnWriter writer, IEnumerable<KeyValuePair<string, object>> values)
    {
        using (writer.PushSequence(new Asn1Tag(TagClass.Application, 16, true)))
        {
            writer.WriteInteger(1);
            WriteDictionary(writer, values);
        }
    }

    private static void WriteDictionary(AsnWriter writer, IEnumerable<KeyValuePair<string, object>> values)
    {
        // Entries are sorted by the UTF-8 bytes of their key, as CoreEntitlements looks keys up with a binary search.
        using (writer.PushSequence(new Asn1Tag(TagClass.ContextSpecific, 16, true)))
        {
            foreach (KeyValuePair<string, object> pair in values.OrderBy(x => Encoding.UTF8.GetBytes(x.Key), Utf8KeyComparer.Instance))
            {
                using (writer.PushSequence())
                {
                    writer.WriteCharacterString(UniversalTagNumber.UTF8String, pair.Key);
                    WriteValue(writer, pair.Value);
                }
            }
        }
    }

    private static void WriteValue(AsnWriter writer, object value)
    {
        switch (value)
        {
            case bool boolean:
                writer.WriteBoolean(boolean);
                break;
            case int number:
                writer.WriteInteger(number);
                break;
            case long number:
                writer.WriteInteger(number);
                break;
            case string str:
                writer.WriteCharacterString(UniversalTagNumber.UTF8String, str);
                break;
            case byte[] bytes:
                writer.WriteOctetString(bytes);
                break;
            case IEnumerable<KeyValuePair<string, object>> dict:
                WriteDictionary(writer, dict);
                break;
            case IEnumerable array:
                using (writer.PushSequence())
                {
                    foreach (object? item in array)
                        WriteValue(writer, item ?? throw new InvalidOperationException("Null values cannot be encoded."));
                }

                break;
            default:
                throw new InvalidOperationException("Unsupported value type: " + value.GetType().Name);
        }
    }

    private sealed class Utf8KeyComparer : IComparer<byte[]>
    {
        internal static readonly Utf8KeyComparer Instance = new Utf8KeyComparer();

        public int Compare(byte[]? x, byte[]? y) => x.AsSpan().SequenceCompareTo(y);
    }
}