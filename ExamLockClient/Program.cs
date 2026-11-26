using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO.Pipes;
using System.Security.Principal;

namespace ExamLockClient;

internal static class Program
{
    private const string ResumePipeOption = "--resume-pipe";
    private const string ResumeSidOption = "--resume-sid";
    private const string WaitPidOption = "--wait-for-pid";
    private static NamedPipeClientStream? _outgoingRelaunch;

    internal static string? StartupConfigPath { get; private set; }
    internal static ExamClientProfile Profile { get; private set; } = null!;

    [STAThread]
    private static void Main()
    {
        ApplicationConfiguration.Initialize();
        var args = Environment.GetCommandLineArgs();
        StartupConfigPath = ParseStartupConfigPath(args);
        if (args.Contains(ResumePipeOption, StringComparer.Ordinal))
        {
            try
            {
                Profile = ReceiveRelaunchProfile(args);
            }
            catch
            {
                ShowRelaunchFailure(null);
                return;
            }
        }
        else
        {
            Profile = ExamClientProfile.Current();
        }

        try
        {
            Application.Run(new MainForm());
        }
        finally
        {
            _outgoingRelaunch?.Dispose();
            Profile.Dispose();
        }
    }

    private static ExamClientProfile ReceiveRelaunchProfile(string[] args)
    {
        if (!IsAdministrator() || !Guid.TryParseExact(ReadOption(args, ResumePipeOption), "N", out var name) ||
            !uint.TryParse(ReadOption(args, WaitPidOption), out var previousPid) || previousPid == Environment.ProcessId ||
            ReadOption(args, ResumeSidOption) is not { } rawSid)
        {
            throw new InvalidOperationException("Invalid Windows profile handoff.");
        }

        return ProfileHandoff.Receive(name, new SecurityIdentifier(rawSid), previousPid);
    }

    internal static bool TryRelaunchAsAdministrator(IWin32Window? owner = null, string? configPath = null)
    {
        try
        {
            var name = Guid.NewGuid();
            using var identity = WindowsIdentity.GetCurrent();
            var psi = new ProcessStartInfo
            {
                FileName = Application.ExecutablePath,
                WorkingDirectory = Environment.CurrentDirectory,
                UseShellExecute = true,
                Verb = "runas"
            };

            configPath ??= StartupConfigPath;
            if (!string.IsNullOrWhiteSpace(configPath))
            {
                psi.ArgumentList.Add("--config");
                psi.ArgumentList.Add(configPath);
            }

            psi.ArgumentList.Add(ResumePipeOption);
            psi.ArgumentList.Add(name.ToString("N"));
            psi.ArgumentList.Add(ResumeSidOption);
            psi.ArgumentList.Add(identity.User!.Value);
            psi.ArgumentList.Add(WaitPidOption);
            psi.ArgumentList.Add(Environment.ProcessId.ToString(CultureInfo.InvariantCulture));
            using var process = Process.Start(psi);
            if (process is null)
            {
                return false;
            }

            _outgoingRelaunch = ProfileHandoff.Connect(name, process.Id);
            return true;
        }
        catch (Win32Exception ex) when (ex.NativeErrorCode == 1223)
        {
            return false;
        }
        catch
        {
            ShowRelaunchFailure(owner);
            return false;
        }
    }

    private static string? ReadOption(string[] args, string option)
    {
        var index = Array.LastIndexOf(args, option);
        return index >= 0 && index + 1 < args.Length ? args[index + 1] : null;
    }

    private static void ShowRelaunchFailure(IWin32Window? owner) => MessageBox.Show(owner, Lang.T("adminRelaunchFail"),
        Lang.T("adminTitle"), MessageBoxButtons.OK, MessageBoxIcon.Warning);

    internal static bool IsAdministrator()
    {
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            var principal = new WindowsPrincipal(identity);
            return principal.IsInRole(WindowsBuiltInRole.Administrator);
        }
        catch
        {
            return false;
        }
    }

    private static string? ParseStartupConfigPath(string[] args)
    {
        string? configPath = null;
        for (var i = 1; i < args.Length; i++)
        {
            if (string.Equals(args[i], "--config", StringComparison.OrdinalIgnoreCase) && i + 1 < args.Length)
            {
                configPath = args[++i];
            }
        }

        return configPath;
    }
}
