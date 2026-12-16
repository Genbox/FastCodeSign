using System.Diagnostics.CodeAnalysis;

namespace Genbox.FastCodeSign.Enums;

[SuppressMessage("Design", "CA1008:Enums should have zero value", Justification = "Mirrors Apple's CPU_SUBTYPE_ANY (-1); Apple defines no generic zero subtype.")]
public enum CpuSubType : uint
{
    // See https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/osfmk/mach/machine.h#L138
    Any = uint.MaxValue
}