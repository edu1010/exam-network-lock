using System.Diagnostics;
using System.Net;
using Microsoft.Diagnostics.Tracing.Parsers;
using Microsoft.Diagnostics.Tracing.Session;

namespace ExamLockClient;

/// <summary>
/// Observes destination metadata for outgoing UDP/443 traffic in an elevated Windows process.
/// The kernel events expose endpoints and process IDs, with no packet content.
/// </summary>
internal sealed class Udp443Trace(Func<IPAddress, bool> matches) : IDisposable
{
    internal readonly record struct Peer(IPAddress Address, int Port, int ProcessId);

    private const int MaxPending = 8;
    private const int MaxRecent = 256;
    private const long RepeatDelayMilliseconds = 30_000;
    private readonly object _gate = new();
    private readonly Dictionary<Peer, long> _recent = new();
    private readonly List<Peer> _pending = new();
    private TraceEventSession? _session;
    private bool _disposed;

    internal bool TryStart()
    {
        if (!OperatingSystem.IsWindows() || TraceEventSession.IsElevated() != true)
        {
            return false;
        }

        try
        {
            _session = new TraceEventSession("ExamLock-UDP-" + Guid.NewGuid().ToString("N"),
                TraceEventSessionOptions.Create | TraceEventSessionOptions.NoRestartOnCreate)
            {
                BufferSizeMB = 8
            };
            _session.EnableKernelProvider(KernelTraceEventParser.Keywords.NetworkTCPIP);
            var source = _session.Source;
            source.Kernel.UdpIpSend += data => Observe(data.daddr, data.dport, data.ProcessID);
            source.Kernel.UdpIpSendIPV6 += data => Observe(data.daddr, data.dport, data.ProcessID);
            _ = Task.Run(() =>
            {
                try
                {
                    source.Process();
                }
                catch (Exception ex)
                {
                    Debug.WriteLine($"The optional ExamLock UDP trace stopped: {ex.Message}");
                }
                finally
                {
                    StopSession();
                }
            });
            return true;
        }
        catch (Exception ex)
        {
            Debug.WriteLine($"The optional ExamLock UDP trace is unavailable: {ex.Message}");
            StopSession();
            return false;
        }
    }

    internal void Observe(IPAddress address, int port, int processId)
    {
        if (port != 443 || processId <= 0)
        {
            return;
        }

        if (address.IsIPv4MappedToIPv6)
        {
            address = address.MapToIPv4();
        }

        if (!matches(address))
        {
            return;
        }

        var peer = new Peer(address, port, processId);
        var now = Environment.TickCount64;
        lock (_gate)
        {
            if (_disposed || _pending.Count >= MaxPending ||
                (_recent.TryGetValue(peer, out var previous) && now - previous < RepeatDelayMilliseconds))
            {
                return;
            }

            if (_recent.Count >= MaxRecent)
            {
                _recent.Remove(_recent.MinBy(entry => entry.Value).Key);
            }

            _recent[peer] = now;
            _pending.Add(peer);
        }
    }

    internal Peer[] Drain()
    {
        lock (_gate)
        {
            var batch = _pending.ToArray();
            _pending.Clear();
            return batch;
        }
    }

    public void Dispose()
    {
        lock (_gate)
        {
            _disposed = true;
            _pending.Clear();
            _recent.Clear();
        }

        StopSession();
    }

    private void StopSession()
    {
        try
        {
            Interlocked.Exchange(ref _session, null)?.Dispose();
        }
        catch (Exception ex)
        {
            Debug.WriteLine($"Stopping the ExamLock UDP trace failed: {ex.Message}");
        }
    }
}
