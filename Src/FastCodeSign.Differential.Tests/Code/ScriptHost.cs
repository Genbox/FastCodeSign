using System.Runtime.ExceptionServices;
using System.Runtime.Versioning;

namespace Genbox.FastCodeSign.Differential.Tests.Code;

[SupportedOSPlatform("windows")]
internal static class ScriptHost
{
    internal static bool IsWsh(string extension) => extension is ".vbs" or ".js";

    /// <summary>
    /// Runs a Windows signing or verification call. The Windows Script Host SIP (wshext.dll) loads the script engines through COM and fails on the MTA threads
    /// xUnit runs tests on, so its calls run on an STA thread.
    /// </summary>
    internal static T Run<T>(string extension, Func<T> action)
    {
        if (!IsWsh(extension))
            return action();

        T result = default!;
        ExceptionDispatchInfo? error = null;

        Thread thread = new Thread(() =>
        {
            try
            {
                result = action();
            }
            catch (Exception ex)
            {
                error = ExceptionDispatchInfo.Capture(ex);
            }
        });

        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        thread.Join();

        error?.Throw();
        return result;
    }
}
