using System.Diagnostics.CodeAnalysis;

namespace Genbox.FastCodeSign.Abstracts;

[SuppressMessage("Design", "CA1040:Avoid empty interfaces", Justification = "Marker interface used to type handler-specific bundle options.")]
public interface IBundleOptions; // Marker interface for provider options