using System.Diagnostics;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

namespace ExamLockClient;

/// <summary>Transfers the original Windows account across an administrator relaunch.</summary>
internal static class ProfileHandoff
{
    private const string PipePrefix = "ExamLock-Relaunch-";
    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(15);

    internal static ExamClientProfile Receive(Guid name, SecurityIdentifier sid, uint previousPid)
    {
        var security = new PipeSecurity();
        security.AddAccessRule(new PipeAccessRule(sid, PipeAccessRights.ReadWrite, AccessControlType.Allow));
        using var owner = WindowsIdentity.GetCurrent();
        security.AddAccessRule(new PipeAccessRule(owner.User!, PipeAccessRights.FullControl, AccessControlType.Allow));
        using var server = NamedPipeServerStreamAcl.Create(PipePrefix + name.ToString("N"), PipeDirection.InOut,
            1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous, 1, 1, security);
        using var timeout = new CancellationTokenSource(Timeout);
        server.WaitForConnectionAsync(timeout.Token).GetAwaiter().GetResult();
        using var currentProcess = Process.GetCurrentProcess();
        if (!GetNamedPipeClientProcessId(server.SafePipeHandle, out var peerPid) || peerPid != previousPid ||
            !GetNamedPipeClientSessionId(server.SafePipeHandle, out var peerSession) || peerSession != currentProcess.SessionId ||
            ReadByte(server, timeout.Token) != 1)
        {
            throw new InvalidOperationException("The previous Windows process could not be verified.");
        }

        WindowsIdentity? identity = null;
        server.RunAsClient(() => identity = WindowsIdentity.GetCurrent(TokenAccessLevels.Query |
            TokenAccessLevels.Duplicate | TokenAccessLevels.Impersonate));
        if (identity is null || identity.User != sid || identity.ImpersonationLevel != TokenImpersonationLevel.Impersonation)
        {
            identity?.Dispose();
            throw new InvalidOperationException("The previous Windows account could not be verified.");
        }

        // Windows supplies the live peer's token. Keep it after the old process exits.
        var profile = ExamClientProfile.FromIdentity(identity);
        try
        {
            server.WriteByte(1);
            server.Flush();
            // The old process keeps the pipe open until it releases its exam log and listener.
            if (ReadByte(server, timeout.Token) != -1)
            {
                throw new IOException("Unexpected exam client handoff response.");
            }

            return profile;
        }
        catch
        {
            profile.Dispose();
            throw;
        }
    }

    internal static NamedPipeClientStream Connect(Guid name, int elevatedPid)
    {
        var client = new NamedPipeClientStream(".", PipePrefix + name.ToString("N"), PipeDirection.InOut,
            PipeOptions.Asynchronous, TokenImpersonationLevel.Impersonation);
        try
        {
            using var timeout = new CancellationTokenSource(Timeout);
            client.ConnectAsync(timeout.Token).GetAwaiter().GetResult();
            if (!GetNamedPipeServerProcessId(client.SafePipeHandle, out var peerPid) || peerPid != elevatedPid)
            {
                throw new InvalidOperationException("The elevated Windows process could not be verified.");
            }

            client.WriteByte(1);
            client.Flush();
            if (ReadByte(client, timeout.Token) != 1)
            {
                throw new IOException("The elevated Windows process could not resume the student session.");
            }

            return client;
        }
        catch
        {
            client.Dispose();
            throw;
        }
    }

    private static int ReadByte(PipeStream stream, CancellationToken cancellation)
    {
        var buffer = new byte[1];
        return stream.ReadAsync(buffer.AsMemory(), cancellation).AsTask().GetAwaiter().GetResult() == 0 ? -1 : buffer[0];
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetNamedPipeClientProcessId(SafePipeHandle pipe, out uint processId);

    [DllImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetNamedPipeClientSessionId(SafePipeHandle pipe, out uint sessionId);

    [DllImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetNamedPipeServerProcessId(SafePipeHandle pipe, out uint processId);
}
