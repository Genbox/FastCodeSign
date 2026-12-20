using System.Text.RegularExpressions;

namespace Genbox.FastCodeSign.Internal.Bundles;

internal sealed class ResourceRules
{
    private readonly List<Rule> _rules = new List<Rule>();

    internal ResourceRules(Dictionary<string, object> values)
    {
        foreach ((string pattern, object value) in values)
        {
            Regex regex;

            try
            {
                regex = new Regex(pattern, RegexOptions.CultureInvariant | RegexOptions.ExplicitCapture, TimeSpan.FromSeconds(1));
            }
            catch (ArgumentException ex)
            {
                throw new InvalidDataException($"Invalid resource pattern '{pattern}'.", ex);
            }

            if (value is bool include)
            {
                _rules.Add(new Rule(regex, 1, new RuleDecision(true, !include, false, false)));
                continue;
            }

            if (value is not Dictionary<string, object> options)
                throw new InvalidDataException($"The resource rule '{pattern}' must be a boolean or a dictionary.");

            double weight = options.GetValueOrDefault("weight", 1) switch
            {
                double number => number,
                long number => number,
                int number => number,
                _ => throw new InvalidDataException($"Invalid weight for resource rule '{pattern}'.")
            };

            RuleDecision decision = new RuleDecision(true, options.GetValueOrDefault("omit") is true,
                options.GetValueOrDefault("nested") is true, options.GetValueOrDefault("optional") is true);

            _rules.Add(new Rule(regex, weight, decision));
        }
    }

    // The highest weight wins. Preserve the first match on ties.
    internal RuleDecision Evaluate(string relativePath)
    {
        Rule? best = null;

        foreach (Rule rule in _rules)
        {
            if ((best == null || rule.Weight > best.Weight) && rule.Pattern.IsMatch(relativePath))
                best = rule;
        }

        return best?.Decision ?? default;
    }

    // Apple's BundleDiskRep::defaultResourceRules. The keys are Apple's exact strings, unescaped dots included: codesign --verify --strict rejects
    // any other rule that omits files as "resource envelope is obsolete (custom omit rules)". A shallow bundle has no separate Resources directory and no nested code locations.
    internal static Dictionary<string, object> BuildRules(bool shallow) => shallow
        ? new Dictionary<string, object>(StringComparer.Ordinal)
        {
            { @"^version.plist$", true },
            { @"^.*", true },
            { @"^.*\.lproj/", new Dictionary<string, object>(StringComparer.Ordinal) { { "optional", true }, { "weight", 1000.0 } } },
            { @"^Base\.lproj/", new Dictionary<string, object>(StringComparer.Ordinal) { { "weight", 1010.0 } } },
            { @"^.*\.lproj/locversion.plist$", new Dictionary<string, object>(StringComparer.Ordinal) { { "omit", true }, { "weight", 1100.0 } } }
        }
        : new Dictionary<string, object>(StringComparer.Ordinal)
        {
            { @"^Resources/", true },
            { @"^Resources/.*\.lproj/", new Dictionary<string, object>(StringComparer.Ordinal) { { "optional", true }, { "weight", 1000.0 } } },
            { @"^Resources/.*\.lproj/locversion.plist$", new Dictionary<string, object>(StringComparer.Ordinal) { { "omit", true }, { "weight", 1100.0 } } },
            { @"^Resources/Base\.lproj/", new Dictionary<string, object>(StringComparer.Ordinal) { { "weight", 1010.0 } } },
            { @"^version.plist$", true }
        };

    internal static Dictionary<string, object> BuildRules2(bool shallow) => shallow
        ? new Dictionary<string, object>(StringComparer.Ordinal)
        {
            { @"^.*", true },
            { @".*\.dSYM($|/)", new Dictionary<string, object>(StringComparer.Ordinal) { { "weight", 11.0 } } },
            { @"^(.*/)?\.DS_Store$", new Dictionary<string, object>(StringComparer.Ordinal) { { "omit", true }, { "weight", 2000.0 } } },
            { @"^Info\.plist$", new Dictionary<string, object>(StringComparer.Ordinal) { { "omit", true }, { "weight", 20.0 } } },
            { @"^version\.plist$", new Dictionary<string, object>(StringComparer.Ordinal) { { "weight", 20.0 } } },
            { @"^embedded\.provisionprofile$", new Dictionary<string, object>(StringComparer.Ordinal) { { "weight", 20.0 } } },
            { @"^PkgInfo$", new Dictionary<string, object>(StringComparer.Ordinal) { { "omit", true }, { "weight", 20.0 } } },
            { @"^.*\.lproj/", new Dictionary<string, object>(StringComparer.Ordinal) { { "optional", true }, { "weight", 1000.0 } } },
            { @"^Base\.lproj/", new Dictionary<string, object>(StringComparer.Ordinal) { { "weight", 1010.0 } } },
            { @"^.*\.lproj/locversion.plist$", new Dictionary<string, object>(StringComparer.Ordinal) { { "omit", true }, { "weight", 1100.0 } } }
        }
        : new Dictionary<string, object>(StringComparer.Ordinal)
        {
            { @"^.*", true },
            { @".*\.dSYM($|/)", new Dictionary<string, object>(StringComparer.Ordinal) { { "weight", 11.0 } } },
            { @"^(.*/)?\.DS_Store$", new Dictionary<string, object>(StringComparer.Ordinal) { { "omit", true }, { "weight", 2000.0 } } },
            { @"^(Frameworks|SharedFrameworks|PlugIns|Plug-ins|XPCServices|Helpers|MacOS|Library/(Automator|Spotlight|LoginItems))/", new Dictionary<string, object>(StringComparer.Ordinal) { { "nested", true }, { "weight", 10.0 } } },
            { @"^[^/]+$", new Dictionary<string, object>(StringComparer.Ordinal) { { "nested", true }, { "weight", 10.0 } } },
            { @"^embedded\.provisionprofile$", new Dictionary<string, object>(StringComparer.Ordinal) { { "weight", 20.0 } } },
            { @"^Info\.plist$", new Dictionary<string, object>(StringComparer.Ordinal) { { "omit", true }, { "weight", 20.0 } } },
            { @"^PkgInfo$", new Dictionary<string, object>(StringComparer.Ordinal) { { "omit", true }, { "weight", 20.0 } } },
            { @"^Resources/", new Dictionary<string, object>(StringComparer.Ordinal) { { "weight", 20.0 } } },
            { @"^Resources/.*\.lproj/", new Dictionary<string, object>(StringComparer.Ordinal) { { "optional", true }, { "weight", 1000.0 } } },
            { @"^Resources/.*\.lproj/locversion.plist$", new Dictionary<string, object>(StringComparer.Ordinal) { { "omit", true }, { "weight", 1100.0 } } },
            { @"^Resources/Base\.lproj/", new Dictionary<string, object>(StringComparer.Ordinal) { { "weight", 1010.0 } } },
            { @"^version\.plist$", new Dictionary<string, object>(StringComparer.Ordinal) { { "weight", 20.0 } } }
        };

    private sealed record Rule(Regex Pattern, double Weight, RuleDecision Decision);
}