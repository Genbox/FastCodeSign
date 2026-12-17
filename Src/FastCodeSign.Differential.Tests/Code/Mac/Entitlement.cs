namespace Genbox.FastCodeSign.Differential.Tests.Code.Mac;

/// <summary>An entitlement and its value: a bool, string, string array or int, the types FastCodeSign's <see cref="MachObjects.Entitlements" /> takes.</summary>
internal sealed record Entitlement(string Key, object Value)
{
    public static implicit operator Entitlement(string key) => new Entitlement(key, true);

    /// <summary>The value as the plist XML element codesign is given.</summary>
    internal string ToPlistValue() => Value switch
    {
        true => "<true/>",
        false => "<false/>",
        string s => $"<string>{System.Security.SecurityElement.Escape(s)}</string>",
        int i => $"<integer>{i.ToString(System.Globalization.CultureInfo.InvariantCulture)}</integer>",
        string[] { Length: 0 } => "<array/>",
        string[] a => $"<array>\n\t\t{string.Join("\n\t\t", a.Select(x => $"<string>{System.Security.SecurityElement.Escape(x)}</string>"))}\n\t</array>",
        _ => throw new NotSupportedException(Value.GetType().Name)
    };

    /// <summary>A canonical form of the value, to compare values read back from a plist.</summary>
    internal string Canonical() => Value switch
    {
        bool b => b ? "true" : "false",
        string s => "string:" + s,
        int i => "integer:" + i.ToString(System.Globalization.CultureInfo.InvariantCulture),
        string[] a => "array:[" + string.Join('|', a) + "]",
        _ => throw new NotSupportedException(Value.GetType().Name)
    };
}
