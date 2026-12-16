using System.Diagnostics.CodeAnalysis;
using Xunit.Sdk;

namespace Genbox.FastCodeSign.Tests.Code;

[SuppressMessage("Maintainability", "CA1515:Consider making public types internal", Justification = "Theory parameter type of public test methods (SS020), so it must be public.")]
public abstract class XUnitTest : IXunitSerializable
{
    private const string IdKey = "id";
    private string _id;

    protected XUnitTest() : this(string.Empty) {}

    protected XUnitTest(string id)
    {
        _id = id;
    }

    public void Deserialize(IXunitSerializationInfo info) => _id = info.GetValue<string>(IdKey)!;
    public void Serialize(IXunitSerializationInfo info) => info.AddValue(IdKey, _id);
}