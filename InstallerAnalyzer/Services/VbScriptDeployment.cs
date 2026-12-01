using InstallerAnalyzer.Models;

namespace InstallerAnalyzer.Services;

internal static class VbScriptDeployment
{
    internal static VbScriptArchitectures Required(InstallAnalysis? proof, AnalysisResult? source = null)
    {
        var required = (proof?.VbScriptRequired ?? VbScriptArchitectures.None) |
                       (source?.Identity.Msi?.VbScriptActions ?? VbScriptArchitectures.None);
        if (InstallShieldProfile.IsVerifiedMitel(proof?.InstallerSha256) ||
            InstallShieldProfile.IsVerifiedMitel(source?.Identity.Sha256))
            required |= VbScriptArchitectures.X86;
        return required;
    }

    internal static string ArchitectureNames(VbScriptArchitectures required) => required switch
    {
        VbScriptArchitectures.X86 => "32-bit",
        VbScriptArchitectures.X64 => "64-bit",
        _ => "32-bit and 64-bit"
    };

    internal static string Notice(VbScriptArchitectures required) =>
        required == VbScriptArchitectures.None ? "" :
        $"Requires {ArchitectureNames(required)} VBScript on target devices. Enable the Windows VBScript optional feature before deployment.";

    internal static string Preflight(VbScriptArchitectures required)
    {
        if (required == VbScriptArchitectures.None) return "";
        var views = new List<string>();
        if (required.HasFlag(VbScriptArchitectures.X86)) views.Add("'Registry32'");
        if (required.HasFlag(VbScriptArchitectures.X64)) views.Add("'Registry64'");
        return $$"""
# {{Notice(required)}}
foreach ($IaVBScriptView in @({{string.Join(", ", views)}})) {
    if ($IaVBScriptView -eq 'Registry64' -and -not [Environment]::Is64BitOperatingSystem) {
        throw 'This package requires 64-bit VBScript on a 64-bit edition of Windows.'
    }
    $IaVBScriptRegistry = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', $IaVBScriptView)
    try {
        $IaVBScriptRegistration = $IaVBScriptRegistry.OpenSubKey('SOFTWARE\Classes\CLSID\{B54F3741-5B07-11CF-A4B0-00AA004A55E8}\InprocServer32')
        try {
            $IaVBScriptDll = if ($IaVBScriptRegistration) { $IaVBScriptRegistration.GetValue('') }
        } finally {
            if ($IaVBScriptRegistration) { $IaVBScriptRegistration.Dispose() }
        }
    } finally { $IaVBScriptRegistry.Dispose() }
    if (-not $IaVBScriptDll) {
        throw "VBScript machine registration is missing ($IaVBScriptView). Enable the Windows VBScript optional feature and retry."
    }
}

""";
    }
}
