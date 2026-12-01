using System.IO;
using System.Text.RegularExpressions;
using InstallerAnalyzer.Models;

namespace InstallerAnalyzer.Services;

internal static partial class InstallShieldProfile
{
    internal const string BasicMsiArguments = "/s /v\"/qn REBOOT=ReallySuppress\"";
    internal const string VerifiedMitelHash = "5AA18D5E2DF472C9FB2068B673C0CE1D0087BD064442703F757380909D8B9F98";
    internal const int MaximumSetupIniBytes = 64 * 1024;

    internal static bool IsVerifiedMitel(string? hash) =>
        string.Equals(hash, VerifiedMitelHash, StringComparison.OrdinalIgnoreCase);

    internal static InstallShieldSubtype FromMedia(string ini, string launcher, Func<string, bool> hasSibling, out string? msiName)
    {
        msiName = null;
        var startup = false;
        var values = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var raw in ini.Split('\n'))
        {
            var line = raw.Trim();
            if (line.StartsWith('['))
            {
                startup = line.Equals("[Startup]", StringComparison.OrdinalIgnoreCase);
                continue;
            }

            if (!startup || line.StartsWith(';')) continue;
            var separator = line.IndexOf('=');
            if (separator > 0 && !values.TryAdd(line[..separator].Trim(), line[(separator + 1)..].Trim().Trim('"')))
                return InstallShieldSubtype.Unknown;
        }

        if (!string.Equals(values.GetValueOrDefault("LauncherName", "Setup.exe"), launcher, StringComparison.OrdinalIgnoreCase))
            return InstallShieldSubtype.Unknown;

        var package = values.GetValueOrDefault("PackageName", "");
        if (!SimpleMsiName().IsMatch(package) || !hasSibling(package)) return InstallShieldSubtype.Unknown;
        msiName = package;
        return values.GetValueOrDefault("ScriptDriven") switch
        {
            "0" => InstallShieldSubtype.BasicMsi,
            "1" => InstallShieldSubtype.InstallScript,
            _ => InstallShieldSubtype.Unknown
        };
    }

    internal static InstallShieldSubtype FromDirectory(string installer)
    {
        try
        {
            var directory = Path.GetDirectoryName(Path.GetFullPath(installer))!;
            using var config = File.OpenRead(Path.Combine(directory, "setup.ini"));
            if (config.Length > MaximumSetupIniBytes) return InstallShieldSubtype.Unknown;
            using var reader = new StreamReader(config);
            return FromMedia(reader.ReadToEnd(), Path.GetFileName(installer),
                name => File.Exists(Path.Combine(directory, name)), out _);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            return InstallShieldSubtype.Unknown;
        }
    }

    [GeneratedRegex(@"\A[^\\/:*?""<>|\p{C}]+\.msi\z", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant)]
    private static partial Regex SimpleMsiName();
}
