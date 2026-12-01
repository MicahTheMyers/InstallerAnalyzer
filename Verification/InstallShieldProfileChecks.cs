using System.IO;
using System.IO.Compression;
using InstallerAnalyzer.Models;
using InstallerAnalyzer.Services;

internal static class InstallShieldProfileChecks
{
    internal static void Run(string root, Action<bool, string> check)
    {
        var folder = Path.Combine(root, "installshield-profile");
        Directory.CreateDirectory(folder);
        var launcher = Path.Combine(folder, "Setup.exe");
        var setupIni = Path.Combine(folder, "setup.ini");
        var msi = Path.Combine(folder, "Demo.msi");
        File.WriteAllText(launcher, "InstallShield Setup Kernel setup.iss /f1");
        File.WriteAllText(msi, "Inert packaged MSI fixture");
        const string media = "[Startup]\nLauncherName=Setup.exe\nPackageName=Demo.msi\n";
        var detector = new InstallerDetector();

        File.WriteAllText(setupIni, media + "ScriptDriven=0");
        var result = detector.Analyze(launcher);
        check(result.Kind == InstallerKind.InstallShield && result.InstallShieldSubtype == InstallShieldSubtype.BasicMsi &&
            !result.NeedsIss && result.SuggestedArguments == InstallShieldProfile.BasicMsiArguments,
            "Basic MSI media overrides generic InstallShield response-file markers");

        var zip = Path.Combine(root, "installshield-media.zip");
        using (var archive = ZipFile.Open(zip, ZipArchiveMode.Create))
            foreach (var input in new[] { launcher, setupIni, msi })
                archive.CreateEntryFromFile(input, "Media/" + Path.GetFileName(input));
        var archived = InstallerArchive.Inspect(zip, @"Media\Setup.exe", Path.Combine(root, "inspect-installshield"), out var setup);
        result = detector.Analyze(setup, archived);
        check(result.InstallShieldSubtype == InstallShieldSubtype.BasicMsi && archived.InstallShieldMsiName == "Demo.msi" &&
            !result.NeedsIss, "ZIP classification uses the selected launcher's own sibling Setup.ini and MSI");

        File.WriteAllText(setupIni, media + "ScriptDriven=1");
        result = detector.Analyze(launcher);
        check(result.InstallShieldSubtype == InstallShieldSubtype.InstallScript && result.NeedsIss, "Script-driven InstallShield media still requires a response file");

        File.WriteAllText(setupIni, media + "ScriptDriven=0\nScriptDriven=1");
        result = detector.Analyze(launcher);
        check(result.InstallShieldSubtype == InstallShieldSubtype.Unknown && result.NeedsIss, "Conflicting InstallShield metadata keeps the original response-file fallback");

        var proof = new InstallAnalysis { InstallerSha256 = InstallShieldProfile.VerifiedMitelHash };
        check(VbScriptDeployment.Required(proof) == VbScriptArchitectures.X86 &&
            VbScriptDeployment.Required(new InstallAnalysis()) == VbScriptArchitectures.None,
            "The exact lifecycle-tested Mitel hash records a 32-bit requirement without affecting other files");
    }
}
