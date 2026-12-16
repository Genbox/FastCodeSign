using System.Diagnostics.CodeAnalysis;

namespace Genbox.FastCodeSign.Abstracts;

[SuppressMessage("Design", "CA1040:Avoid empty interfaces", Justification = "Marker interface used to type handler-specific format options.")]
public interface IFormatOptions; // Marker interface for provider options