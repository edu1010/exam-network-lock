using System.Runtime.InteropServices;
using System.Security.Principal;

namespace ExamLockClient;

internal sealed class ExamClientProfile : IDisposable
{
    private static readonly Guid ProfileFolder = new("5E6C858F-0E22-4760-9AFE-EA3317B67173");
    private static readonly Guid LocalAppDataFolder = new("F1B32785-6FBA-4FCF-9D55-7B8E7F157091");
    private static readonly Guid RoamingAppDataFolder = new("3EB685DB-65F9-4CF6-A03A-E3EF65729F3D");
    private readonly WindowsIdentity? _identity;

    private ExamClientProfile(WindowsIdentity? identity, string home, string local, string roaming, string userName)
    {
        _identity = identity;
        UserProfilePath = home;
        LocalAppDataPath = local;
        RoamingAppDataPath = roaming;
        UserName = userName;
    }

    internal string UserProfilePath { get; }
    internal string LocalAppDataPath { get; }
    internal string RoamingAppDataPath { get; }
    internal string UserName { get; }

    internal static ExamClientProfile Current() => new(null,
        Environment.GetFolderPath(Environment.SpecialFolder.UserProfile, Environment.SpecialFolderOption.DoNotVerify),
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData, Environment.SpecialFolderOption.DoNotVerify),
        Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData, Environment.SpecialFolderOption.DoNotVerify),
        Environment.UserName);

    // Takes ownership of the verified pipe client's Windows identity.
    internal static ExamClientProfile FromIdentity(WindowsIdentity identity)
    {
        try
        {
            return new(identity, GetKnownFolder(ProfileFolder, identity), GetKnownFolder(LocalAppDataFolder, identity),
                GetKnownFolder(RoamingAppDataFolder, identity),
                WindowsIdentity.RunImpersonated(identity.AccessToken, () => Environment.UserName));
        }
        catch
        {
            identity.Dispose();
            throw;
        }
    }

    internal T RunInProfile<T>(Func<T> action) => _identity is null
        ? action()
        : WindowsIdentity.RunImpersonated(_identity.AccessToken, action);

    internal void RunInProfile(Action action)
    {
        if (_identity is null)
        {
            action();
        }
        else
        {
            WindowsIdentity.RunImpersonated(_identity.AccessToken, action);
        }
    }

    private static string GetKnownFolder(Guid folder, WindowsIdentity identity)
    {
        const uint dontVerify = 0x4000;
        var result = SHGetKnownFolderPath(in folder, dontVerify, identity.AccessToken, out var rawPath);
        try
        {
            Marshal.ThrowExceptionForHR(result);
            var path = Marshal.PtrToStringUni(rawPath);
            if (string.IsNullOrWhiteSpace(path) || !Path.IsPathFullyQualified(path))
            {
                throw new IOException("The Windows profile folder could not be resolved.");
            }

            return path;
        }
        finally
        {
            Marshal.FreeCoTaskMem(rawPath);
        }
    }

    public void Dispose() => _identity?.Dispose();

    [DllImport("shell32.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int SHGetKnownFolderPath(in Guid folder, uint flags,
        Microsoft.Win32.SafeHandles.SafeAccessTokenHandle token, out IntPtr path);
}
