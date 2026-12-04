using System.IO;
using System.Reflection;
using System.Windows;
using System.Windows.Controls;
using InstallerAnalyzer;
using InstallerAnalyzer.Models;
using InstallerAnalyzer.Services;

internal static class Program
{
    private static int passed;
    private static void Check(bool condition, string name)
    {
        if (!condition) throw new Exception("FAIL " + name);
        Console.WriteLine("PASS " + name); passed++;
    }
    private static RegressionTestRecord Item(string hash, string result = "PASS", FailureCategory category = FailureCategory.None, string owner = "") =>
        new() { Installer = hash + ".exe", InstallerSha256 = hash, ProductName = "Product", Publisher = "Publisher",
            InstallerType = "Msi", Result = result, Failure = new() { Category = category, Owner = owner } };
    private static RegressionRun Run(params RegressionTestRecord[] items) =>
        new() { Version = "test", Mode = "SilentOnlyUnattended", Completed = DateTimeOffset.Now, Tests = items.ToList() };
    private static string Classification(RegressionTestRecord old, RegressionTestRecord current) =>
        RegressionHistoryService.Compare(Run(current), Run(old)).First().Classification;

    [STAThread]
    public static int Main(string[] args)
    {
        var root = Path.GetFullPath(args[0]);
        Directory.CreateDirectory(root);
        if (args.Length >= 2 && args[1] == "--editor-live") return SandboxScriptEditorChecks.Live(root);
        if (args.Length == 1)
        {
            const string odisArguments = "-i deploy --offline_mode -q -o \"Collection.xml\" --installer_version \"1.39.0.174\"";
            const string odisProduct = "Autodesk Civil 3D 2027";
            var image = new InstallerArchive("deployment.zip", @"Civil3D\image\Installer.exe", "");
            Check(AutodeskOdisDeployment.GetImageManifest(image, odisArguments, odisProduct) == "Collection.xml",
                "Autodesk ODIS accepts the offline deployment command with a sibling manifest");
            foreach (var (archive, arguments, product) in new (InstallerArchive?, string, string)[]
            {
                (null, odisArguments, odisProduct),
                (image, "-q", odisProduct),
                (image, odisArguments.Replace("Collection.xml", @"C:\Deploy\Collection.xml"), odisProduct),
                (image, odisArguments, "Autodesk ODIS")
            })
            {
                var rejected = false;
                try { AutodeskOdisDeployment.GetImageManifest(archive, arguments, product); }
                catch (InvalidOperationException) { rejected = true; }
                Check(rejected, "Autodesk ODIS rejects an incomplete or nonportable deployment configuration");
            }
        }
        if(args.Length>=4 && args[1]=="--recording-catalog-check") return RecordingCatalogChecks.Run(root,args[2],args[3],false);
        if(args.Length>=4 && args[1]=="--recover-recording-catalog") return RecordingCatalogChecks.Run(root,args[2],args[3],true);
        if(args.Length>=4 && args[1]=="--component-catalog-check") return ComponentCatalogChecks.SavedProof(root,args[2],args[3],false);
        if(args.Length>=4 && args[1]=="--recover-gint-catalog") return ComponentCatalogChecks.SavedProof(root,args[2],args[3],true);
        if(args.Length>=4 && args[1]=="--prepare-gint-datto-live") return GintComponentChecks.PrepareDatto(root,args[2],args[3]);
        if(args.Length>=3 && args[1]=="--gint-component-live") return GintComponentChecks.Live(root,args[2]);
        if(args.Length>=3 && args[1]=="--gint-netfx3") return GintNetFx3Checks.Run(root,args[2]);
        if(args.Length>=4 && args[1]=="--prepare-datto-live") return DattoRmmLiveChecks.Prepare(root,args[2],args[3]);
        if(args.Length>=4 && args[1]=="--prepare-recorded-deployment") return RecordedDeploymentChecks.Prepare(root,args[2],args[3]);
        if(args.Length>=2 && args[1]=="--netfx3-stage") { NetFx3SandboxSource.Stage(root); return 0; }
        if(args.Length>=2 && args[1]=="--sandbox-compatibility-live") return NetFx3LifecycleChecks.Run(root, true);
        if(args.Length>=2 && args[1]=="--netfx3-lifecycle") return NetFx3LifecycleChecks.Run(root);
        if(args.Length>=2 && args[1]=="--startup-profile") return StartupPerformanceChecks.Run(root);
        if(args.Length>=2 && args[1]=="--startup-live") return SandboxStartupLiveChecks.Run(root);
        if(args.Length>=3 && args[1]=="--recording-startup-live") return SandboxStartupLiveChecks.RunRecordingLaunch(root,args[2]);
        if(args.Length>=3 && args[1]=="--live-full-runner") return LiveRunnerChecks.Run(root,args[2],silentOnly:false);
        if(args.Length>=3 && args[1]=="--live-cancel-recording") return LiveCancellationChecks.Run(root,args[2],afterLaunch:false,recording:true);
        if(args.Length>=3 && args[1]=="--condition-oracle") return ConditionOracleChecks.Run(root,args[2]);
        if (args.Length >= 2 && args[1] == "--signed-untrusted") return RealSignedUpdateChecks.RunUntrusted(root);
        if (args.Length >= 3 && args[1] == "--signed-handoff") return RealSignedUpdateChecks.Run(root, args[2]);
        if (args.Length >= 3 && args[1] is "--live-cancel-startup" or "--live-cancel-install") return LiveCancellationChecks.Run(root, args[2], args[1] == "--live-cancel-install");
        if (args.Length >= 3 && args[1] == "--campaign") return LiveCampaignChecks.Run(root, args[2]);
        if (args.Length >= 3 && args[1] == "--live") return LiveSandboxChecks.Run(root, args[2]);
        if (args.Length >= 4 && args[1] == "--live-archive")
            return LiveSandboxChecks.Run(root, args[2], archiveEntry: args[3],
                installerCompatibility: args.Skip(4).Contains("--legacy-compatibility", StringComparer.Ordinal));
        if (args.Length >= 3 && args[1] == "--live-prerequisites") return LiveSandboxChecks.Run(root, args[2],requirePropertySnapshot:true);
        if (args.Length >= 3 && args[1] == "--live-runner") return LiveRunnerChecks.Run(root, args[2]);
        try
        {
            var msixRoot = Directory.CreateDirectory(Path.Combine(root, "msix-attachments")).FullName;
            var msixPath = Path.Combine(msixRoot, "app.msixbundle");
            File.WriteAllText(msixPath, "fixture app");
            var dependencyFolder = Directory.CreateDirectory(msixPath + MsixDependencyService.Suffix).FullName;
            var dependencyPath = Path.Combine(dependencyFolder, "framework.appx");
            File.WriteAllText(dependencyPath, "fixture framework");
            var dependency = new MsixDependency("framework.appx", MsixDependencyService.Hash(dependencyPath));
            Check(InstallerQueueScanner.Scan(msixRoot, CancellationToken.None).SequenceEqual(new[] { msixPath }),
                "An MSIX attachment is queued only with its primary package");
            Check(MsixDependencyService.Matches(msixPath, new[] { dependency }), "MSIX dependency hash matches the recorded evidence");
            var msixProof = new InstallAnalysis { MsixDependencies = [dependency] };
            var msixScript = ImmyBotScriptGenerator.Generate(new AnalysisResult { Kind = InstallerKind.Msix, FilePath = msixPath }, "", "App", msixProof);
            Check(msixScript.Contains("-DependencyPath") && msixScript.Contains(dependency.Sha256), "MSIX script verifies its attachment before installation");
            var msixZip = Path.Combine(root, "msix-fixture.zip");
            ImmyBotPackageExporter.Export(msixZip, msixPath, null, null, msixProof.MsixDependencies);
            using (var archive = System.IO.Compression.ZipFile.OpenRead(msixZip))
                Check(archive.Entries.Any(entry => entry.FullName.Replace('\\', '/') == "app.msixbundle.dependencies/framework.appx"), "MSIX export includes the validated framework attachment");
            File.AppendAllText(dependencyPath, "changed");
            Check(!MsixDependencyService.Matches(msixPath, msixProof.MsixDependencies), "Changed MSIX dependency invalidates the catalog match");
            Check(Classification(Item("A"), Item("A")) == "UNCHANGED PASS", "Pass remains pass");
            Check(Classification(Item("A", "FAIL"), Item("A")) == "IMPROVED", "Failed installer improves");
            Check(Classification(Item("A"), Item("A", "FAIL")) == "REGRESSION", "Passed installer regresses");
            Check(Classification(Item("A", "FAIL"), Item("A", "FAIL")) == "UNCHANGED FAIL", "Failure remains failure");
            var changed = RegressionHistoryService.Compare(Run(Item("B")), Run(Item("A")));
            Check(changed.Count == 2 && changed[0].Classification == "NEW" && changed[1].Classification == "REMOVED / NOT TESTED",
                "Changed bytes are new even with identical product metadata");
            var renamed = Item("A"); renamed.Installer = "renamed.exe";
            Check(Classification(Item("A"), renamed) == "UNCHANGED PASS", "Renamed identical bytes match");
            Check(Classification(Item("A"), Item("A", "FAIL", FailureCategory.SandboxStartupFailure, "Sandbox")) == "INFRASTRUCTURE",
                "Sandbox failure is not installer regression");
            Check(Classification(Item("A", "FAIL", FailureCategory.AnalyzerInfrastructureFailure, "Analyzer"), Item("A")) == "INFRASTRUCTURE",
                "Recovery from analyzer failure is not installer improvement");
            Check(Classification(Item("A"), Item("A", "STOPPED", FailureCategory.Cancelled, "User")) == "REMOVED / NOT TESTED",
                "Cancellation is not a regression");
            Check(Classification(Item("A"), Item("A", "NOT TESTED")) == "REMOVED / NOT TESTED", "Queued untested installer remains untested");
            Check(Classification(Item("A"), Item("A", "TIMEOUT", FailureCategory.Timeout, "Unknown")) == "INCONCLUSIVE",
                "Unknown timeout is inconclusive rather than an installer regression");
            Check(Classification(Item("A"), Item("A", "TIMEOUT", FailureCategory.Timeout, "Sandbox")) == "INFRASTRUCTURE",
                "Known heartbeat timeout remains visibly infrastructure");
            var mode = Run(Item("A")); mode.Mode = "FullAnalysis";
            Check(RegressionHistoryService.Compare(mode, Run(Item("A")))[0].Classification == "NOT COMPARABLE", "Different modes are not compared as regressions");
            var filename1 = new RegressionTestRecord { Installer = "setup.exe" };
            var filename2 = new RegressionTestRecord { Installer = "setup.exe" };
            Check(!RegressionHistoryService.SameInstaller(filename1, filename2), "Filename alone never matches");
            var legacy = Item(""); var legacy2 = Item("");
            Check(RegressionHistoryService.SameInstaller(legacy, legacy2), "Hashless legacy match requires stable product identity");
            legacy2.Publisher = "Different";
            Check(!RegressionHistoryService.SameInstaller(legacy, legacy2), "Different publisher rejects legacy match");
            Check(!RegressionHistoryService.SameInstaller(Item("A"), legacy), "Missing hash does not match known hash");
            var duplicate = Run(Item(""), Item(""));
            Check(RegressionHistoryService.Compare(Run(Item("")), duplicate)[0].Classification == "NEW", "Ambiguous legacy identities are not paired");

            var historyRoot = Path.Combine(root, "history");
            var history = new RegressionHistoryService(historyRoot);
            var baseline = Run(Item("A")); history.Save(baseline); history.SetBaseline(baseline);
            var second = Run(Item("A", "FAIL")); history.Save(second);
            var reloaded = new RegressionHistoryService(historyRoot);
            Check(reloaded.Load().Count == 2, "All runs survive service restart");
            Check(reloaded.BaselineId() == baseline.Id, "Baseline survives service restart");
            Check(RegressionHistoryService.Compare(reloaded.Load().Single(r => r.Id == second.Id), baseline)[0].Classification == "REGRESSION",
                "Persisted results compare correctly after restart");
            history.ClearBaseline();
            Check(history.BaselineId() is null && history.Load().Count == 2, "Clearing baseline preserves runs");
            baseline.Stopped = true;
            try { history.SetBaseline(baseline); Check(false, "Stopped baseline rejected"); }
            catch (InvalidOperationException) { Check(true, "Stopped baseline rejected"); }
            baseline.Stopped = false; baseline.Completed = null;
            try { history.SetBaseline(baseline); Check(false, "Incomplete baseline rejected"); }
            catch (InvalidOperationException) { Check(true, "Incomplete baseline rejected"); }
            File.WriteAllText(Path.Combine(historyRoot, Guid.NewGuid().ToString("N") + ".json"), "{bad json");
            Check(history.Load().Count == 2 && history.Warnings.Count == 1, "Corrupt run is reported without hiding valid runs");
            File.WriteAllText(Path.Combine(historyRoot, "baseline.json"), "{bad");
            Check(history.BaselineId() is null && history.Warnings.Count == 2, "Corrupt baseline is reported without crash");
            var invalid = Run(Item("A")); invalid.SchemaVersion = 99;
            try { history.Save(invalid); Check(false, "Unknown schema rejected"); }
            catch (InvalidDataException) { Check(true, "Unknown schema rejected"); }
            invalid = Run(Item("A")); invalid.Id = "../escape";
            try { history.Save(invalid); Check(false, "Unsafe identity rejected"); }
            catch (InvalidDataException) { Check(true, "Unsafe identity rejected"); }
            Check(!Directory.EnumerateFiles(historyRoot, "*.tmp").Any(), "Atomic writes leave no temporary files");

            var file = Path.Combine(root, "setup.exe"); File.WriteAllText(file, "original");
            var hash1 = RegressionHistoryService.HashFile(file);
            File.WriteAllText(file, "changed");
            Check(hash1 != RegressionHistoryService.HashFile(file), "Retest identity detects replaced bytes");

            Check(FailureClassificationService.Classify("FAIL", "failed", new() { SilentUninstallUiDetected = true }, "Sandbox lifecycle").Category ==
                FailureCategory.UninstallerUiDetected, "Uninstaller UI classified");
            Check(FailureClassificationService.Classify("FAIL", "failed", new() { SilentReinstallUiDetected = true }, "Sandbox lifecycle").Category ==
                FailureCategory.InstallerUiDetected, "Installer UI classified");
            Check(FailureClassificationService.Classify("FAIL", "PREREQUISITE REQUIRED: runtime", null, "Sandbox lifecycle").Category ==
                FailureCategory.PrerequisiteMissing, "Prerequisite classified");
            Check(FailureClassificationService.Classify("FAIL", "PREREQUISITE REQUIRED during uninstall", null, "Sandbox lifecycle").Category ==
                FailureCategory.PrerequisiteMissing, "Required word is not mistaken for UI evidence");
            Check(FailureClassificationService.Classify("FAIL", "incomplete", new() { RebootRequired = true }, "Sandbox lifecycle").Category ==
                FailureCategory.RebootRequired, "Reboot classified separately");
            Check(FailureClassificationService.Classify("TIMEOUT", "No Sandbox heartbeat activity.", null, "Sandbox lifecycle").Infrastructure,
                "Heartbeat timeout belongs to infrastructure");
            Check(FailureClassificationService.Classify("FAIL", "Input error", null, "Static analysis").Owner == "Analyzer",
                "Static preparation failure belongs to analyzer");
            Check(FailureClassificationService.Classify("STOPPED", "cancelled", null, "Sandbox startup").Category == FailureCategory.Cancelled,
                "Startup cancellation is not a Sandbox fault");
            var explanation = FailureClassificationService.Explain(new() { Installer = "Example.msi",
                Failure = FailureClassificationService.Classify("FAIL", "visible uninstaller UI", new() { SilentUninstallUiDetected = true }, "Uninstall"),
                Attempts = new() { new() { Name = "MSI", Command = "/qn", ExitCode = 1603, Outcome = "Rejected", UiDetected = true } } });
            Check(explanation.Contains("UninstallerUiDetected") && explanation.Contains("1603") && explanation.Contains("/qn") && explanation.Contains("Next investigation"),
                "Local explanation exposes classification, evidence and attempts");

            RoadmapChecks.Run(root, Check);
            SandboxStartupChecks.Run(root, Check);
            AppControlChecks.Run(root, Check);
            FullRoadmapChecks.Run(root, Check);
            UpdateSecurityChecks.Run(root, Check);
            PrerequisiteFileChecks.Run(root, Check);
            PayloadTraceChecks.Run(root, Check);
            BitsMappingChecks.Run(root, Check);
            BitsCompletionChecks.Run(root, Check);
            InstallerArchiveChecks.Run(root, Check);
            InstallShieldProfileChecks.Run(root, Check);
            ResponseFileChecks.Run(root, Check);
            PeDependencyChecks.Run(root, Check);
            MsiConditionChecks.Run(root, Check);
            MsiPropertyChecks.Run(root, Check);
            typeof(MainWindow).GetProperty("TestModeDirectoryOverride", BindingFlags.Static | BindingFlags.NonPublic)!.SetValue(null, Path.Combine(root, "ui-test-mode"));
            typeof(MainWindow).GetProperty("SettingsPathOverride", BindingFlags.Static | BindingFlags.NonPublic)!.SetValue(null, Path.Combine(root, "ui-settings.json"));
            typeof(InstallerCatalogService).GetField("TestDatabasePath", BindingFlags.Static | BindingFlags.NonPublic)!.SetValue(null, Path.Combine(root, "ui-catalog.db"));
            var app = new Application();
            typeof(AnalysisHistoryService).GetField("TestFolder", BindingFlags.Static | BindingFlags.NonPublic)!.SetValue(null, Path.Combine(root, "analysis-history"));
            SynchronizationContext.SetSynchronizationContext(new System.Windows.Threading.DispatcherSynchronizationContext(app.Dispatcher));
            File.WriteAllText(Path.Combine(root, "ui-settings.json"), """{"Theme":"Hacker"}""");
            var window = new MainWindow();
            Check(window.Title == "Installer Analyzer", "Main window title uses Installer Analyzer branding");
            var dattoPreview = (ComboBox)window.FindName("DattoScriptKindBox");
            Check(dattoPreview.SelectedItem is ComboBoxItem { Content: "PowerShell payload" },
                "Datto starts on the PowerShell payload preview");
            var versionClick = typeof(MainWindow).GetMethod("RegisterAboutVersionClick", BindingFlags.Instance | BindingFlags.NonPublic)!;
            bool OpenGameOnClick() => (bool)versionClick.Invoke(window, null)!;
            for (var round = 0; round < 2; round++)
            {
                Check(Enumerable.Range(0, 9).All(_ => !OpenGameOnClick()) && OpenGameOnClick(),
                    "About version opens Package Trail on the tenth click and resets the count");
            }

            var gameType = typeof(MainWindow).Assembly.GetType("InstallerAnalyzer.PackageTrailWindow", throwOnError: true)!;
            new System.Windows.Interop.WindowInteropHelper(window).EnsureHandle();
            var game = (Window)Activator.CreateInstance(gameType, window)!;
            const BindingFlags gameMembers = BindingFlags.Instance | BindingFlags.NonPublic;
            void PlayAction(string name) => gameType.GetMethod(name, gameMembers)!.Invoke(game, null);
            var package = gameType.GetField("_package", gameMembers)!;
            var trail = (List<(int X, int Y)>)gameType.GetField("_trail", gameMembers)!.GetValue(game)!;
            var state = gameType.GetField("_state", gameMembers)!;
            package.SetValue(game, (trail[0].X + 1, trail[0].Y));
            PlayAction("Advance");
            Check(trail.Count == 3, "Package Trail waits for the player to start");
            PlayAction("TogglePlay");
            PlayAction("Advance");
            Check(trail.Count == 4 && !trail.Contains(((int, int))package.GetValue(game)!),
                "Package Trail grows and places the next package in a free cell");
            PlayAction("TogglePlay");
            var pausedHead = trail[0];
            PlayAction("Advance");
            Check(trail[0] == pausedHead, "Package Trail pauses movement");
            PlayAction("TogglePlay");
            for (var tick = 0; tick < 18; tick++)
                PlayAction("Advance");
            Check(state.GetValue(game)!.ToString() == "Lost", "Package Trail ends when the trail hits the wall");
            PlayAction("TogglePlay");
            Check(trail.Count == 3 && state.GetValue(game)!.ToString() == "Running", "Package Trail starts a fresh game after a loss");
            RadioButton ThemeRadio(MainWindow owner, string name) => (RadioButton)typeof(MainWindow)
                .GetField(name, BindingFlags.Instance | BindingFlags.NonPublic | BindingFlags.Public)!.GetValue(owner)!;
            var hackerTheme = ThemeRadio(window, "HackerThemeRadio");
            Check(hackerTheme.Visibility == Visibility.Collapsed && ThemeRadio(window, "DarkThemeRadio").IsChecked == true,
                "Hacker stays hidden for legacy settings without an earned unlock");

            var nextDirection = gameType.GetField("_nextDirection", gameMembers)!;
            var steps = Enumerable.Repeat((X: 1, Y: 0), 8)
                .Concat(Enumerable.Repeat((X: 0, Y: 1), 7))
                .Concat(Enumerable.Repeat((X: -1, Y: 0), 10));
            foreach (var step in steps)
            {
                package.SetValue(game, (trail[0].X + step.X, trail[0].Y + step.Y));
                nextDirection.SetValue(game, step);
                PlayAction("Advance");
                if (trail.Count == 27)
                    Check(hackerTheme.Visibility == Visibility.Collapsed, "Hacker stays hidden at 24 packages");
            }
            var unlockNotice = (TextBlock)gameType.GetField("UnlockNotice", gameMembers)!.GetValue(game)!;
            Check(trail.Count == 28 && hackerTheme.Visibility == Visibility.Visible &&
                  unlockNotice.Visibility == Visibility.Visible && hackerTheme.IsChecked != true,
                "Collecting the 25th package unlocks Hacker without activating it");
            game.Close();
            var reopenedWindow = new MainWindow();
            Check(ThemeRadio(reopenedWindow, "HackerThemeRadio").Visibility == Visibility.Visible,
                "Hacker unlock persists when the app reopens");
            reopenedWindow.Close();
            T Field<T>(string name) => (T)typeof(MainWindow).GetField(name, BindingFlags.Instance | BindingFlags.NonPublic | BindingFlags.Public)!.GetValue(window)!;
            void Invoke(string name, params object[] values) => typeof(MainWindow).GetMethod(name, BindingFlags.Instance | BindingFlags.NonPublic)!.Invoke(window, values);
            var installedRuntime = new UninstallEntry
            {
                DisplayName = "Microsoft Visual C++ 2015 x64 Additional Runtime",
                DisplayVersion = "14.0.24212",
                Publisher = "Microsoft Corporation"
            };
            var failedRecording = new InstallAnalysis
            {
                DiscoverySucceeded = false,
                InstallerExitCode = 1603,
                NewUninstallEntries = new() { installedRuntime }
            };
            var installAnalysisField = typeof(MainWindow).GetField("_installAnalysis", BindingFlags.Instance | BindingFlags.NonPublic)!;
            var choosePrimary = typeof(MainWindow).GetMethod("ChooseBestEntry", BindingFlags.Instance | BindingFlags.NonPublic)!;
            var productBox = Field<TextBox>("ProductBox");
            var previousProduct = productBox.Text;
            installAnalysisField.SetValue(window, failedRecording);
            productBox.Text = "Mitel Connect";
            Check(choosePrimary.Invoke(window, new object[] { failedRecording.NewUninstallEntries }) is null,
                "Prerequisite-only InstallShield failure leaves the primary application unidentified");
            Invoke("UpdateSandboxDashboard");
            Check(Field<TextBlock>("SandboxPrimaryText").Text.Contains("No primary") &&
                  ((IEnumerable<string>)Field<ItemsControl>("SandboxDependencyList").ItemsSource).Single().Contains(installedRuntime.DisplayName),
                "Sandbox keeps prerequisite entries visible when primary discovery fails");
            productBox.Text = "Microsoft Visual C++ 2015";
            Check(ReferenceEquals(choosePrimary.Invoke(window, new object[] { failedRecording.NewUninstallEntries }), installedRuntime),
                "A runtime package can still be identified when it is the requested product");
            installAnalysisField.SetValue(window, null);
            productBox.Text = previousProduct;
            Invoke("UpdateSandboxDashboard");
            var testPage = Field<Grid>("TestModePage");
            var scroll = (ScrollViewer)testPage.Children[0];
            Check(((Grid)scroll.Content).RowDefinitions.Count == 5, "Comparison area has its own layout row");
            var combo = Field<ComboBox>("RegressionCurrentRunBox");
            var baselineBox = Field<ComboBox>("RegressionBaselineBox");
            baseline = Run(Item("A"));
            second = Run(Item("A", "FAIL", FailureCategory.UninstallerUiDetected, "Installer"));
            combo.ItemsSource = new[] { second }; combo.SelectedItem = second;
            baselineBox.ItemsSource = new[] { baseline }; baselineBox.SelectedItem = baseline;
            Invoke("UpdateRegressionComparison");
            var comparisons = Field<ListBox>("RegressionComparisonList");
            Check(comparisons.Items.Count == 1 && ((RegressionComparison)comparisons.Items[0]).Classification == "REGRESSION",
                "WPF comparison presents persisted model classifications");
            comparisons.SelectedIndex = 0;
            Check(Field<TextBox>("RegressionResultDetails").Text.Contains("BASELINE") &&
                  Field<TextBox>("RegressionResultDetails").Text.Contains("CURRENT"), "WPF selection presents both results");
            typeof(MainWindow).GetField("_catalogRecords", BindingFlags.NonPublic | BindingFlags.Instance)!.SetValue(window,
                new List<CatalogRecord>
                {
                    new() { Product = "WinDirStat", Version = "2.5", Publisher = "Example Publisher", Family = "Msi", Validations = 2,
                        Sha256 = new string('A', 64), ProductFamily = "WinDirStat", Architecture = "x64", DeploymentSource = "WinDirStat-x64.msi",
                        DeploymentMechanism = "MSI", InstallArguments = "/qn /norestart", UninstallType = "MsiProductCode" },
                    new() { Product = "Imported Tool", Origin = "Imported candidate", Family = "Nsis", Publisher = "Other" }
                });
            Field<TextBox>("CatalogSearchBox").Text = "Example Publisher";
            Check(Field<ListBox>("CatalogList").Items.Count == 1, "Catalog search filters by publisher metadata");
            Field<ListBox>("CatalogList").SelectedIndex = 0;
            Check(Field<TextBox>("CatalogDetailsText").Text.Contains("Deployment source: WinDirStat-x64.msi") &&
                  Field<TextBox>("CatalogDetailsText").Text.Contains("Local validations: 2"), "Catalog selection explains source, strategy and proof counts");
            Invoke("ShowPage", Field<Grid>("CatalogPage"));
            Check(Field<Grid>("CatalogPage").Visibility == Visibility.Visible && Field<Grid>("TestModePage").Visibility == Visibility.Collapsed,
                "Catalog navigation switches pages without overlapping Test Mode");
            var content = (FrameworkElement)window.Content;
            content.Measure(new Size(1240, 900)); content.Arrange(new Rect(0, 0, 1240, 900)); content.UpdateLayout();
            var bitmap = new System.Windows.Media.Imaging.RenderTargetBitmap(1240, 900, 96, 96, System.Windows.Media.PixelFormats.Pbgra32);
            bitmap.Render(content);
            var png = new System.Windows.Media.Imaging.PngBitmapEncoder(); png.Frames.Add(System.Windows.Media.Imaging.BitmapFrame.Create(bitmap));
            using (var output = File.Create(Path.Combine(root, "catalog-layout.png"))) png.Save(output);
            RegressionInteractionChecks.Run(window, root, Check);
            ApplicationLogoChecks.Run(root, Check);
            NetFx3Checks.Run(root, Check);
            SandboxCompatibilityChecks.Run(window, root, Check);
            GintComponentChecks.Run(window, root, Check);
            ComponentCatalogChecks.Ui(window, Check);
            RecordingCatalogChecks.Ui(window, Check);
            PerformanceChecks.Run(window, root, Check);
            ClaudeAssistantChecks.Run(window, root, Check);
            RoadmapUiChecks.Run(window, root, Check);
            WindowBoundsChecks.Run(window, root, Check);
            BentleyBootstrapperChecks.Run(root, Check);
            BentleyTargetUiChecks.Run(window, Check);
            AppControlChildChecks.Run(Check);
            DattoRmmChecks.Run(window, root, Check);
            TimeoutSettingsChecks.Run(window, root, Check);
            InstallerUsabilityChecks.Run(window, root, Check);
            SandboxTroubleshootingChecks.Run(window, root, Check);
            SandboxScriptEditorChecks.Run(window, root, Check);
            AiSettingsContextChecks.Run(root, Check);
            EditorScrollbarChecks.Run(window, root, Check);
            NormalRunAiChecks.Run(window, root, Check);
            window.Close();
            Console.WriteLine($"RESULT: {passed} passed, 0 failed");
            return 0;
        }
        catch (Exception ex) { Console.Error.WriteLine(ex); return 1; }
    }
}
