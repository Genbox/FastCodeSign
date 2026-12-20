#!/usr/bin/env dotnet
// The Builder actions of this repository. Run "dotnet Build.cs -- --help" for the actions and options.
// global.json pins Genbox.Sdk.Build, the SDK that references Builder.
#:sdk Genbox.Sdk.Build

return BuilderHost.Run(args,
[
    new Solution("FastCodeSign.slnx", Package.Library("Genbox.FastCodeSign")),
    new Test("FastCodeSign.Tests"),
    new Test("FastCodeSign.Native.Authenticode.Tests"),
    new Benchmark("FastCodeSign.Benchmarks")
]);