namespace Genbox.FastCodeSign.Internal.Bundles;

internal sealed record SealEntry(string RelativePath, string FullPath, NestedCode? NestedCode, RuleDecision Rule);