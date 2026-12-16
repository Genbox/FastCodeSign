using System.Diagnostics;
using System.Runtime.Versioning;
using System.Text;

namespace Genbox.FastCodeSign.Differential.Tests.Code.Mac;

/// <summary>Runs the macOS command line tools the harness compares against or builds inputs with.</summary>
[SupportedOSPlatform("macos")]
internal static class MacTools
{
    internal const string Codesign = "/usr/bin/codesign";
    internal const string Security = "/usr/bin/security";
    internal const string Clang = "/usr/bin/clang";
    internal const string Lipo = "/usr/bin/lipo";
    internal const string Sudo = "/usr/bin/sudo";

    /// <summary>The harness needs codesign, the Command Line Tools (clang, lipo) and passwordless sudo, to trust its test certificates for code signing.</summary>
    internal static bool IsAvailable => OperatingSystem.IsMacOS() && File.Exists(Codesign) && File.Exists(Clang) && File.Exists(Lipo) && Run(Sudo, "-n", "true").ExitCode == 0;

    internal static (int ExitCode, string Output) Run(string file, params string[] args)
    {
        ProcessStartInfo info = new ProcessStartInfo(file)
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            RedirectStandardInput = true,
            UseShellExecute = false
        };

        foreach (string arg in args)
            info.ArgumentList.Add(arg);

        using Process process = Process.Start(info) ?? throw new InvalidOperationException($"Unable to start {file}.");
        process.StandardInput.Close();

        // Both streams are read as they come, so neither pipe fills up and blocks the tool
        StringBuilder output = new StringBuilder();
        Lock outputLock = new Lock();
        process.OutputDataReceived += (_, e) => Append(e.Data);
        process.ErrorDataReceived += (_, e) => Append(e.Data);
        process.BeginOutputReadLine();
        process.BeginErrorReadLine();

        if (!process.WaitForExit(TimeSpan.FromMinutes(5)))
        {
            process.Kill(true);
            throw new TimeoutException($"{file} {string.Join(' ', args)} did not finish within 5 minutes.");
        }

        process.WaitForExit(); // Waits for the end of both streams

        lock (outputLock)
            return (process.ExitCode, output.ToString().Trim());

        void Append(string? line)
        {
            lock (outputLock)
                output.AppendLine(line);
        }
    }

    /// <summary>Runs the tool and throws with its output when it fails.</summary>
    internal static string RunChecked(string file, params string[] args)
    {
        (int exitCode, string output) = Run(file, args);
        if (exitCode != 0)
            throw new InvalidOperationException($"{Path.GetFileName(file)} {string.Join(' ', args)} failed with exit code {exitCode}: {output}");

        return output;
    }
}
