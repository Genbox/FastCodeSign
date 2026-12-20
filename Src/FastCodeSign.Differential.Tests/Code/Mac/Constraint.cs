using System.Text;
using Genbox.FastCodeSign.MachObjects;

namespace Genbox.FastCodeSign.Differential.Tests.Code.Mac;

/// <summary>A launch or library constraint as a property list file, which codesign reads and FastCodeSign parses with <see cref="MachObjects.LaunchConstraint.FromPropertyList" />.</summary>
internal sealed record Constraint(ConstraintKind Kind, string PropertyList)
{
    internal string Option => Kind == ConstraintKind.Library ? "--library-constraint" : "--launch-constraint-" + Kind.ToString().ToLowerInvariant();

    /// <summary>Writes each constraint next to <paramref name="folder" /> and returns codesign's arguments for them.</summary>
    internal static IEnumerable<string> CodesignArguments(IEnumerable<Constraint> constraints, string folder)
    {
        foreach (Constraint constraint in constraints)
        {
            string path = Path.Combine(folder, constraint.Kind + ".constraint.plist");
            File.WriteAllText(path, constraint.PropertyList);
            yield return constraint.Option;
            yield return path;
        }
    }

    internal static LaunchConstraint? Get(IEnumerable<Constraint>? constraints, ConstraintKind kind)
    {
        Constraint? constraint = constraints?.SingleOrDefault(x => x.Kind == kind);
        return constraint == null ? null : LaunchConstraint.FromPropertyList(Encoding.UTF8.GetBytes(constraint.PropertyList));
    }

    /// <summary>A property list of a dictionary with the given XML content.</summary>
    internal static string Plist(string content) => $"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\">\n<dict>\n{content}\n</dict>\n</plist>\n";
}