namespace Genbox.FastCodeSign.Internal.Bundles;

internal readonly record struct RuleDecision(bool Matched, bool Omit, bool Nested, bool Optional);