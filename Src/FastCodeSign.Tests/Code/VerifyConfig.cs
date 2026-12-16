using System.Runtime.CompilerServices;
using System.Security.Cryptography;

namespace Genbox.FastCodeSign.Tests.Code;

internal static class VerifyConfig
{
    [ModuleInitializer]
    internal static void Initialize() => VerifierSettings.AddExtraSettings(x => x.Converters.Add(new OidConverter()));

    /// <summary>Writes an OID with a friendly name looked up from its value, since the OS-provided names differ between platforms (e.g. "X509v3 Key Usage" on macOS).</summary>
    private sealed class OidConverter : WriteOnlyJsonConverter<Oid>
    {
        private static readonly Dictionary<string, string> _names = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["1.2.840.113549.1.1.1"] = "RSA",
            ["1.2.840.113549.1.1.11"] = "sha256RSA",
            ["1.2.840.113549.1.7.1"] = "PKCS 7 Data",
            ["1.2.840.113549.1.9.3"] = "Content Type",
            ["1.2.840.113549.1.9.4"] = "Message Digest",
            ["1.2.840.113549.1.9.5"] = "Signing Time",
            ["1.3.6.1.5.5.7.3.3"] = "Code Signing",
            ["2.16.840.1.101.3.4.2.1"] = "sha256",
            ["2.5.29.14"] = "Subject Key Identifier",
            ["2.5.29.15"] = "Key Usage",
            ["2.5.29.37"] = "Enhanced Key Usage"
        };

        public override void Write(VerifyJsonWriter writer, Oid value)
        {
            writer.WriteStartObject();
            writer.WriteMember(value, value.Value, "Value");
            writer.WriteMember(value, value.Value != null ? _names.GetValueOrDefault(value.Value) : null, "FriendlyName");
            writer.WriteEndObject();
        }
    }
}
