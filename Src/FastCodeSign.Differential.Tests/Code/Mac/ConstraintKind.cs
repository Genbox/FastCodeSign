namespace Genbox.FastCodeSign.Differential.Tests.Code.Mac;

/// <summary>Which constraint codesign is given: --launch-constraint-self, -parent, -responsible or --library-constraint.</summary>
internal enum ConstraintKind
{
    Self,
    Parent,
    Responsible,
    Library
}
