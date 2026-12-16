#!/usr/bin/env dotnet
// The Builder actions of this repository. Run "dotnet Build.cs -- --help" for the actions and options.
// global.json pins Genbox.Sdk.Build, the SDK that references Builder.
#:sdk Genbox.Sdk.Build

return BuilderHost.Run(args, new BuildSettings
{
    PackagePolicy = new PackagePolicy
    {
        RequireSymbols = true,
        ValidationRules = [.. PackagePolicy.DefaultValidationRules, "Symbols"],
        Packages = [new Package("Genbox.FastCodeSign")]
    },
    Actions =
    [
        new Test("Src/FastCodeSign.Tests/FastCodeSign.Tests.csproj"),
        new Test("Src/FastCodeSign.Native.Authenticode.Tests/FastCodeSign.Native.Authenticode.Tests.csproj"),
        new Pack("Src/FastCodeSign/FastCodeSign.csproj"),
        new Benchmark("Src/FastCodeSign.Benchmarks/FastCodeSign.Benchmarks.csproj"),
        new Build("FastCodeSign.slnx")
    ]
});