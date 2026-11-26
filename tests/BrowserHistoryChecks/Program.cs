using System.Collections.Concurrent;
using System.Runtime.InteropServices;
using System.Security.Principal;
using ExamLockClient;

static void Check(bool condition, string message)
{
    if (!condition)
    {
        throw new InvalidOperationException(message);
    }

    Console.WriteLine("PASS: " + message);
}

static async Task WaitForCount(ConcurrentQueue<(string Host, string Url)> hits, int count)
{
    using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(8));
    while (hits.Count < count)
    {
        await Task.Delay(30, timeout.Token);
    }
}

if (!OperatingSystem.IsWindows())
{
    Console.WriteLine("This check uses the Windows SQLite library.");
    return;
}

using (var current = ExamClientProfile.Current())
using (var identity = WindowsIdentity.GetCurrent())
{
    var pipe = Guid.NewGuid();
    var received = Task.Run(() => ProfileHandoff.Receive(pipe, identity.User!, (uint)Environment.ProcessId));
    using (ProfileHandoff.Connect(pipe, Environment.ProcessId))
    {
        Check(!received.IsCompleted, "The profile handoff waits for the original client to exit");
    }

    using var resumed = await received;
    Check(resumed.UserName == current.UserName && resumed.UserProfilePath == current.UserProfilePath &&
          resumed.LocalAppDataPath == current.LocalAppDataPath && resumed.RoamingAppDataPath == current.RoamingAppDataPath,
        "The Windows pipe token resolves the account's username and profile folders");
    Check(resumed.RunInProfile(() =>
    {
        using var currentIdentity = WindowsIdentity.GetCurrent();
        return currentIdentity.User;
    }) == identity.User, "The profile token remains usable after disconnecting the pipe");
}

var temporary = Directory.CreateTempSubdirectory("examlock-browser-checks-");
try
{
    var chromiumRoot = Path.Combine(temporary.FullName, "Chrome");
    var firefoxRoot = Path.Combine(temporary.FullName, "Firefox");
    var chromePath = Path.Combine(chromiumRoot, "Profile 1", "History");
    var firefoxPath = Path.Combine(firefoxRoot, "abc.default", "places.sqlite");
    var chromiumEpoch = new DateTime(1601, 1, 1, 0, 0, 0, DateTimeKind.Utc);
    var old = (DateTime.UtcNow.AddMinutes(-10) - chromiumEpoch).Ticks / 10;

    using (var chrome = new TestDatabase(chromePath))
    {
        chrome.Execute("CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT); " +
                       "CREATE TABLE visits (id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER);");
        chrome.Execute($"INSERT INTO urls VALUES (1, 'https://gemini.google.com/old'); INSERT INTO visits VALUES (1, 1, {old});");
    }

    using var firefox = new TestDatabase(firefoxPath);
    firefox.Execute("PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0; " +
                    "CREATE TABLE moz_places (id INTEGER PRIMARY KEY, url TEXT); " +
                    "CREATE TABLE moz_historyvisits (id INTEGER PRIMARY KEY, place_id INTEGER, visit_date INTEGER);");

    var hits = new ConcurrentQueue<(string Host, string Url)>();
    using var monitor = new BrowserHistoryMonitor(["gemini.google.com", "aistudio.google.com"], [chromiumRoot], [firefoxRoot], TimeSpan.FromMilliseconds(100));
    monitor.AiUrlVisited += (host, url) => hits.Enqueue((host, url));
    monitor.Start();
    await Task.Delay(250);
    Check(hits.IsEmpty, "Visits from before the exam are ignored");

    var chromiumTime = (DateTime.UtcNow - chromiumEpoch).Ticks / 10;
    var firefoxTime = (DateTime.UtcNow - DateTime.UnixEpoch).Ticks / 10;
    using (var chrome = new TestDatabase(chromePath))
    {
        chrome.Execute("INSERT INTO urls VALUES (2, 'https://www.wikipedia.org/wiki/Java'), " +
                       "(3, 'https://gemini.google.com.example.org/wrong'), " +
                       "(4, 'https://user:secret@aistudio.google.com/prompts/new_chat?token=abc#private'); " +
                       $"INSERT INTO visits VALUES (2, 2, {chromiumTime}), (3, 3, {chromiumTime}), (4, 4, {chromiumTime});");
    }

    firefox.Execute("INSERT INTO moz_places VALUES (1, 'https://gemini.google.com/app/abc123'); " +
                    $"INSERT INTO moz_historyvisits VALUES (1, 1, {firefoxTime});");
    Check(File.Exists(firefoxPath + "-wal"), "Firefox test visit is written while its WAL is open");

    await WaitForCount(hits, 2);
    Check(hits.Contains(("aistudio.google.com", "https://aistudio.google.com/prompts/new_chat")),
        "Chromium history reports the exact host and path without credentials, query or fragment");
    Check(hits.Contains(("gemini.google.com", "https://gemini.google.com/app/abc123")), "Firefox history includes visits in the WAL");
    Check(hits.Count == 2, "Unrelated hosts and lookalike hostname suffixes are ignored");

    using (var chrome = new TestDatabase(chromePath))
    {
        chrome.Execute("INSERT INTO urls VALUES (5, 'https://team.aistudio.google.com/next'); " +
                       $"INSERT INTO visits VALUES (5, 5, {chromiumTime});");
    }

    await WaitForCount(hits, 3);
    Check(hits.Contains(("team.aistudio.google.com", "https://team.aistudio.google.com/next")),
        "Subdomains and additional visits with the same timestamp are detected");
    await Task.Delay(250);
    Check(hits.Count == 3, "Unchanged history is not reported again");
}
finally
{
    temporary.Delete(recursive: true);
}

sealed class TestDatabase : IDisposable
{
    private readonly IntPtr _db;

    public TestDatabase(string path)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        const int readWriteCreate = 2 | 4;
        var status = sqlite3_open_v2(path, out _db, readWriteCreate, IntPtr.Zero);
        if (status != 0)
        {
            Dispose();
            throw new InvalidOperationException($"Could not open test database: SQLite status {status}");
        }
    }

    public void Execute(string sql)
    {
        var status = sqlite3_exec(_db, sql, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero);
        if (status != 0)
        {
            throw new InvalidOperationException($"Test SQL failed: SQLite status {status}");
        }
    }

    public void Dispose() => sqlite3_close(_db);

    [DllImport("winsqlite3.dll", CallingConvention = CallingConvention.StdCall)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int sqlite3_open_v2([MarshalAs(UnmanagedType.LPUTF8Str)] string filename, out IntPtr db, int flags, IntPtr vfs);

    [DllImport("winsqlite3.dll", CallingConvention = CallingConvention.StdCall)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int sqlite3_exec(IntPtr db, [MarshalAs(UnmanagedType.LPUTF8Str)] string sql, IntPtr callback, IntPtr argument, IntPtr error);

    [DllImport("winsqlite3.dll", CallingConvention = CallingConvention.StdCall)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int sqlite3_close(IntPtr db);
}
