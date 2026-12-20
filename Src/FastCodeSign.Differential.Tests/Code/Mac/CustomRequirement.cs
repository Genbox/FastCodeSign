using Genbox.FastCodeSign.MachObjects;

namespace Genbox.FastCodeSign.Differential.Tests.Code.Mac;

/// <summary>The same requirements in codesign's requirement language and built with FastCodeSign's API.</summary>
internal sealed record CustomRequirement(string Text, Func<Requirements> Build);