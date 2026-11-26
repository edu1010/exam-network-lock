using System.Runtime.InteropServices;

namespace ExamLockClient;

/// <summary>
/// Checks current-user browser history for visits to configured AI hosts during the exam.
/// A history match identifies the hostname even when HTTP/3 or shared IP addresses are in use.
/// </summary>
public sealed class BrowserHistoryMonitor : IDisposable
{
    private const int MaxUrlLength = 300;
    private static readonly DateTime ChromiumEpoch = new(1601, 1, 1, 0, 0, 0, DateTimeKind.Utc);
    private static readonly string[] DatabaseFiles = ["", "-wal", "-journal"];

    private readonly string[] _blocklist;
    private readonly string[] _chromiumRoots;
    private readonly string[] _firefoxRoots;
    private readonly TimeSpan _interval;
    private readonly ExamClientProfile? _profile;
    private readonly Dictionary<string, (long Time, long Id)> _cursors = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, FileStamp[]> _lastScans = new(StringComparer.OrdinalIgnoreCase);
    private DateTime _startedUtc;
    private System.Timers.Timer? _timer;
    private int _polling;
    private volatile bool _disposed;

    private readonly record struct FileStamp(DateTime LastWriteUtc, long Length);

    public event Action<string, string>? AiUrlVisited;

    public BrowserHistoryMonitor(IEnumerable<string> blocklist)
        : this(blocklist, ExamClientProfile.Current())
    {
    }

    internal BrowserHistoryMonitor(IEnumerable<string> blocklist, ExamClientProfile profile)
        : this(blocklist, ChromiumRoots(profile), FirefoxRoots(profile), TimeSpan.FromSeconds(5), profile)
    {
    }

    internal BrowserHistoryMonitor(IEnumerable<string> blocklist, string[] chromiumRoots, string[] firefoxRoots,
        TimeSpan interval, ExamClientProfile? profile = null)
    {
        _blocklist = blocklist.Select(entry => entry.Trim().TrimEnd('.'))
            .Where(entry => entry.Length > 0)
            .ToArray();
        _chromiumRoots = chromiumRoots;
        _firefoxRoots = firefoxRoots;
        _interval = interval;
        _profile = profile;
    }

    public void Start()
    {
        if (_disposed || _timer is not null || _blocklist.Length == 0)
        {
            return;
        }

        _startedUtc = DateTime.UtcNow;
        _timer = new System.Timers.Timer(_interval.TotalMilliseconds) { AutoReset = true };
        _timer.Elapsed += (_, _) => Poll();
        _timer.Start();
    }

    private void Poll()
    {
        if (_disposed || Interlocked.Exchange(ref _polling, 1) != 0)
        {
            return;
        }

        try
        {
            ScanProfiles(_chromiumRoots, "History", chromium: true);
            ScanProfiles(_firefoxRoots, "places.sqlite", chromium: false);
        }
        finally
        {
            Interlocked.Exchange(ref _polling, 0);
        }
    }

    private void ScanProfiles(string[] roots, string databaseFile, bool chromium)
    {
        foreach (var root in roots)
        {
            if (!Path.IsPathFullyQualified(root))
            {
                continue;
            }

            string[] profiles;
            try
            {
                profiles = InProfile(() => Directory.GetDirectories(root));
            }
            catch (IOException)
            {
                continue;
            }
            catch (UnauthorizedAccessException)
            {
                continue;
            }

            // Opera can keep History in the root itself.
            foreach (var profile in profiles.Prepend(root))
            {
                if (_disposed)
                {
                    return;
                }

                var path = Path.Combine(profile, databaseFile);
                if (!InProfile(() => File.Exists(path)))
                {
                    continue;
                }

                try
                {
                    Scan(path, chromium);
                }
                catch (IOException)
                {
                    // Browser holds a lock, changes schema or rotates a file. Retry next poll.
                }
                catch (UnauthorizedAccessException)
                {
                    // The browser profile may be accessible only to its owner.
                }
            }
        }
    }

    private void Scan(string path, bool chromium)
    {
        var files = DatabaseFiles.Select(suffix => path + suffix).ToArray();
        var stamps = InProfile(() => files.Select(GetStamp).ToArray());
        if (_lastScans.TryGetValue(path, out var scanned) && stamps.SequenceEqual(scanned))
        {
            return;
        }

        if (!_cursors.TryGetValue(path, out var cursor))
        {
            var epoch = chromium ? ChromiumEpoch : DateTime.UnixEpoch;
            cursor = ((_startedUtc - epoch).Ticks / 10, long.MaxValue);
        }

        // Query a short-lived copy to avoid modifying the browser database or competing for its locks.
        // Include the journal/WAL, where current visits can live until the browser checkpoints.
        var temp = Directory.CreateTempSubdirectory("examlock-history-");
        List<(string Host, string Url)> matches = [];
        try
        {
            var copy = Path.Combine(temp.FullName, "history.sqlite");
            for (var i = 0; i < files.Length; i++)
            {
                if (stamps[i].Length < 0)
                {
                    continue;
                }

                using var source = InProfile(() => File.Open(files[i], FileMode.Open, FileAccess.Read,
                    FileShare.ReadWrite | FileShare.Delete));
                using var destination = File.Create(copy + DatabaseFiles[i]);
                source.CopyTo(destination);
            }

            if (!InProfile(() => stamps.SequenceEqual(files.Select(GetStamp))))
            {
                return;
            }

            foreach (var visit in ReadVisits(copy, chromium, cursor))
            {
                cursor = (visit.Time, visit.Id);
                if (MatchUrl(visit.Url) is { } match)
                {
                    matches.Add(match);
                }
            }
        }
        finally
        {
            try
            {
                // All copied data, including unrelated history, stays in this process's temporary folder.
                temp.Delete(recursive: true);
            }
            catch (IOException)
            {
                // Best effort if another Windows service temporarily holds an open handle.
            }
            catch (UnauthorizedAccessException)
            {
            }
        }

        _cursors[path] = cursor;
        _lastScans[path] = stamps;
        foreach (var (host, url) in matches)
        {
            if (_disposed)
            {
                return;
            }

            AiUrlVisited?.Invoke(host, url);
        }
    }

    private static FileStamp GetStamp(string path)
    {
        var info = new FileInfo(path);
        return info.Exists ? new(info.LastWriteTimeUtc, info.Length) : new(DateTime.MinValue, -1);
    }

    private (string Host, string Url)? MatchUrl(string value)
    {
        if (!Uri.TryCreate(value, UriKind.Absolute, out var uri) || uri.Scheme is not ("https" or "http"))
        {
            return null;
        }

        var host = uri.IdnHost.TrimEnd('.');
        if (!_blocklist.Any(entry => host.Equals(entry, StringComparison.OrdinalIgnoreCase) ||
                                     host.EndsWith("." + entry, StringComparison.OrdinalIgnoreCase)))
        {
            return null;
        }

        // Query strings, fragments and credentials can contain tokens or personal data.
        var url = $"{uri.Scheme}://{uri.Authority}{uri.AbsolutePath}";
        return (host, url.Length > MaxUrlLength ? url[..MaxUrlLength] + "…" : url);
    }

    private static IEnumerable<(string Url, long Time, long Id)> ReadVisits(string path, bool chromium, (long Time, long Id) cursor)
    {
        const int readWrite = 2; // A copied rollback journal may need recovery.
        var status = sqlite3_open_v2(path, out var db, readWrite, IntPtr.Zero);
        try
        {
            CheckSqlite(status);
            var sql = chromium
                ? "SELECT u.url, v.visit_time, v.id FROM visits v JOIN urls u ON u.id = v.url " +
                  "WHERE v.visit_time >= ?1 AND (v.visit_time > ?1 OR v.id > ?2) ORDER BY v.visit_time, v.id"
                : "SELECT p.url, v.visit_date, v.id FROM moz_historyvisits v JOIN moz_places p ON p.id = v.place_id " +
                  "WHERE v.visit_date >= ?1 AND (v.visit_date > ?1 OR v.id > ?2) ORDER BY v.visit_date, v.id";
            status = sqlite3_prepare_v2(db, sql, -1, out var statement, IntPtr.Zero);
            try
            {
                CheckSqlite(status);
                CheckSqlite(sqlite3_bind_int64(statement, 1, cursor.Time));
                CheckSqlite(sqlite3_bind_int64(statement, 2, cursor.Id));
                const int row = 100;
                const int done = 101;
                while ((status = sqlite3_step(statement)) == row)
                {
                    yield return (Marshal.PtrToStringUTF8(sqlite3_column_text(statement, 0)) ?? string.Empty,
                        sqlite3_column_int64(statement, 1), sqlite3_column_int64(statement, 2));
                }

                if (status != done)
                {
                    CheckSqlite(status);
                }
            }
            finally
            {
                sqlite3_finalize(statement);
            }
        }
        finally
        {
            sqlite3_close(db);
        }
    }

    private static void CheckSqlite(int result)
    {
        if (result != 0)
        {
            throw new IOException($"Reading browser history failed (SQLite status {result}).");
        }
    }

    private T InProfile<T>(Func<T> action) => _profile is null ? action() : _profile.RunInProfile(action);

    private static string[] ChromiumRoots(ExamClientProfile profile)
    {
        var local = profile.LocalAppDataPath;
        var roaming = profile.RoamingAppDataPath;
        return
        [
            Path.Combine(local, "Google", "Chrome", "User Data"),
            Path.Combine(local, "Google", "Chrome Beta", "User Data"),
            Path.Combine(local, "Google", "Chrome SxS", "User Data"),
            Path.Combine(local, "Chromium", "User Data"),
            Path.Combine(local, "Microsoft", "Edge", "User Data"),
            Path.Combine(local, "BraveSoftware", "Brave-Browser", "User Data"),
            Path.Combine(local, "Vivaldi", "User Data"),
            Path.Combine(roaming, "Opera Software", "Opera Stable"),
            Path.Combine(roaming, "Opera Software", "Opera GX Stable")
        ];
    }

    private static string[] FirefoxRoots(ExamClientProfile profile)
    {
        var roaming = profile.RoamingAppDataPath;
        return [Path.Combine(roaming, "Mozilla", "Firefox", "Profiles"), Path.Combine(roaming, "librewolf", "Profiles")];
    }

    public void Dispose()
    {
        _disposed = true;
        _timer?.Dispose();
    }

    // Windows 10+ supplies this library. Restrict loading to System32 to avoid a local DLL override.
    private const string SqliteLibrary = "winsqlite3.dll";

    [DllImport(SqliteLibrary, CallingConvention = CallingConvention.StdCall)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int sqlite3_open_v2([MarshalAs(UnmanagedType.LPUTF8Str)] string filename, out IntPtr db, int flags, IntPtr vfs);

    [DllImport(SqliteLibrary, CallingConvention = CallingConvention.StdCall)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int sqlite3_prepare_v2(IntPtr db, [MarshalAs(UnmanagedType.LPUTF8Str)] string sql, int bytes, out IntPtr statement, IntPtr tail);

    [DllImport(SqliteLibrary, CallingConvention = CallingConvention.StdCall)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int sqlite3_bind_int64(IntPtr statement, int index, long value);

    [DllImport(SqliteLibrary, CallingConvention = CallingConvention.StdCall)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int sqlite3_step(IntPtr statement);

    [DllImport(SqliteLibrary, CallingConvention = CallingConvention.StdCall)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern IntPtr sqlite3_column_text(IntPtr statement, int column);

    [DllImport(SqliteLibrary, CallingConvention = CallingConvention.StdCall)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern long sqlite3_column_int64(IntPtr statement, int column);

    [DllImport(SqliteLibrary, CallingConvention = CallingConvention.StdCall)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int sqlite3_finalize(IntPtr statement);

    [DllImport(SqliteLibrary, CallingConvention = CallingConvention.StdCall)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int sqlite3_close(IntPtr db);
}
