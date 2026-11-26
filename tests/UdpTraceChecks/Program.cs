using System.Net;
using System.Net.Sockets;
using ExamLockClient;
using Microsoft.Diagnostics.Tracing.Session;

static void Check(bool condition, string message)
{
    if (!condition)
    {
        throw new InvalidOperationException(message);
    }

    Console.WriteLine("PASS: " + message);
}

var ipv4 = IPAddress.Parse("192.0.2.10");
var ipv6 = IPAddress.Parse("2001:db8::10");
using var trace = new Udp443Trace(address => address.Equals(ipv4) || address.Equals(ipv6));
trace.Observe(IPAddress.Parse("192.0.2.20"), 443, 42);
trace.Observe(ipv4, 53, 42);
trace.Observe(ipv4, 443, 0);
Check(trace.Drain().Length == 0, "Only UDP/443 to matching destinations with owner PIDs is collected");

trace.Observe(ipv4.MapToIPv6(), 443, 42);
trace.Observe(ipv4, 443, 42);
trace.Observe(ipv6, 443, 43);
var peers = trace.Drain();
Check(peers.Length == 2 && peers.Contains(new Udp443Trace.Peer(ipv4, 443, 42)) &&
    peers.Contains(new Udp443Trace.Peer(ipv6, 443, 43)), "IPv4 and IPv6 destinations preserve attribution and equivalent addresses are deduplicated");
trace.Observe(ipv6, 443, 43);
Check(trace.Drain().Length == 0, "Repeated packets do not produce another report immediately");

for (var pid = 100; pid < 150; pid++)
{
    trace.Observe(ipv4, 443, pid);
}
Check(trace.Drain().Length == 8, "Buffered observations are bounded between polls");
trace.Dispose();
trace.Observe(ipv6, 443, 44);
Check(trace.Drain().Length == 0, "Disposed observers drop new events");

var elevated = TraceEventSession.IsElevated() == true;
if (!elevated)
{
    using var unprivileged = new Udp443Trace(_ => true);
    Check(!unprivileged.TryStart(), "Standard users continue without ETW and no elevation attempt is made");
}

if (args.Contains("--loopback") && !elevated)
{
    Console.WriteLine("SKIP: The ETW loopback check needs an already elevated Windows process.");
}
else if (args.Contains("--loopback"))
{
    using var loopback = new Udp443Trace(IPAddress.IsLoopback);
    Check(loopback.TryStart(), "Elevated process starts a private real-time session");
    using var receiver = new UdpClient(new IPEndPoint(IPAddress.Loopback, 443));
    using var sender = new UdpClient();
    var endpoint = (IPEndPoint)receiver.Client.LocalEndPoint!;
    var expected = new Udp443Trace.Peer(IPAddress.Loopback, 443, Environment.ProcessId);
    var found = false;
    for (var attempt = 0; attempt < 10 && !found; attempt++)
    {
        await sender.SendAsync(new byte[] { 0 }, endpoint);
        await Task.Delay(500);
        found = loopback.Drain().Contains(expected);
    }

    Check(found, "Loopback UDP/443 send produces actual endpoint and process metadata");
}
