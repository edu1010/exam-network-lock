using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using ExamShared;

namespace ExamLockClient;

public sealed partial class MainForm
{
    private ConfigPushReceiver? _pushReceiver;
    private string _logPath = "";
    private string _monitorSessionId = "";
    private bool _transitioning;
    private bool _bluetoothDisabled;
    private int _monitorGeneration;
    private static string StudentDefaultPath => Path.Combine(Program.Profile.RoamingAppDataPath, "ExamLock", "default.config");
    private static string StudentExamRoot => Path.Combine(Program.Profile.UserProfilePath, "ExamLock");

    private async Task RunConfigAction(Func<Task> action)
    {
        if (_transitioning)
        {
            return;
        }

        _transitioning = true;
        await FinishConfigAction(action);
    }

    private async Task FinishConfigAction(Func<Task> action)
    {
        try
        {
            await action();
        }
        catch (Exception ex)
        {
            SetStatus(string.Format(Lang.T("loadFail"), ex.Message));
        }
        finally
        {
            _transitioning = false;
        }
    }

    private async Task LoadConfig(bool manual)
    {
        string? path = null;
        if (!manual)
        {
            path = Program.StartupConfigPath;
            if (string.IsNullOrWhiteSpace(path) || !File.Exists(path))
            {
                path = FindLocalExamConfig() ??
                    (LoadSavedDefault() is not null ? StudentDefaultPath : null);
            }
        }
        else if (!AuthorizeChange(_config, "loadNeedsB"))
        {
            return;
        }

        path ??= PickConfig("dlgSelectConfig");
        if (path is null)
        {
            if (_config is null)
            {
                SetStatus(Lang.T("needConfig"));
            }

            return;
        }

        var envelope = DefaultConfigStore.TryParseSigned(Program.Profile.RunInProfile(() => File.ReadAllText(path, Encoding.UTF8)));
        if (envelope is null)
        {
            SetStatus(Lang.T("integrityFail"));
            return;
        }

        await ActivateConfig(path, envelope.Payload);
    }

    private string? PickConfig(string title)
    {
        using var picker = new OpenFileDialog
        {
            Title = Lang.T(title),
            Filter = "Config Files (*.config)|*.config|All Files (*.*)|*.*"
        };
        return picker.ShowDialog(this) == DialogResult.OK ? picker.FileName : null;
    }

    private static string? FindLocalExamConfig() =>
        new[] { Environment.CurrentDirectory, AppContext.BaseDirectory }
            .Select(dir => Path.Combine(dir, "exam.config")).FirstOrDefault(File.Exists);

    private async Task SetDefaultConfig()
    {
        if (!AuthorizeChange(ConfigAuthority(), "defaultNeedsB") || PickConfig("dlgSelectDefault") is not { } path)
        {
            return;
        }

        var json = Program.Profile.RunInProfile(() => File.ReadAllText(path, Encoding.UTF8));
        var envelope = DefaultConfigStore.TryParseSigned(json);
        if (envelope is null)
        {
            SetStatus(Lang.T("integrityFail"));
            return;
        }

        if (envelope.Payload.IsDefaultConfig != true)
        {
            SetStatus(Lang.T("defaultNotMarked"));
            return;
        }

        try
        {
            SaveStudentDefault(json);
        }
        catch (Exception ex)
        {
            SetStatus(string.Format(Lang.T("defaultSaveFail"), ex.Message));
            return;
        }

        await ApplyNewDefault(envelope.Payload, fromMonitor: false);
    }

    private async Task ApplyNewDefault(ConfigPayload payload, bool fromMonitor)
    {
        var applyNow = _config is null || _config.IsDefaultConfig == true;
        if (applyNow)
        {
            await ActivateConfig(StudentDefaultPath, payload);
        }
        else
        {
            RefreshReporter();
        }

        var message = Lang.T(fromMonitor ? (applyNow ? "defaultPushed" : "defaultPushedLater") : "defaultSaved");
        AddIncident(message);
        if (!applyNow)
        {
            SetStatus(message);
        }
    }

    private ConfigPayload? ConfigAuthority() => LoadSavedDefault() ?? _config;

    private static ConfigPayload? LoadSavedDefault() =>
        Program.Profile.RunInProfile(() => DefaultConfigStore.TryLoad(StudentDefaultPath));

    private static void SaveStudentDefault(string json) =>
        Program.Profile.RunInProfile(() => DefaultConfigStore.Save(json, StudentDefaultPath));

    private bool AuthorizeChange(ConfigPayload? authority, string message)
    {
        var password = _adminPasswordBox.Text;
        _adminPasswordBox.Clear();
        if (authority is null || PasswordHasher.VerifyPassword(password, authority.AdminSaltBase64,
                authority.Iterations, authority.AdminPasswordHashBase64))
        {
            return true;
        }

        if (password.Length > 0)
        {
            AppendLog(LogEvents.AdminAuthFailed);
        }

        SetStatus(Lang.T(message));
        return false;
    }

    private void StartPushReceiver()
    {
        var receiver = new ConfigPushReceiver(ConfigAuthority, ReservePush);
        try
        {
            receiver.Start();
            _pushReceiver = receiver;
        }
        catch (SocketException)
        {
            receiver.Dispose();
            AddIncident(Lang.T("pushUnavailable"));
        }
    }

    private Task<ConfigPushAcceptance> ReservePush(ConfigPayload authority, string target,
        ConfigEnvelope envelope, string json, string fileName, CancellationToken cancellation)
    {
        var completion = new TaskCompletionSource<ConfigPushAcceptance>(TaskCreationOptions.RunContinuationsAsynchronously);
        try
        {
            BeginInvoke(() =>
            {
                if (cancellation.IsCancellationRequested || _transitioning || IsDisposed ||
                    (target == ConfigPushTargets.Exam && _config is { IsDefaultConfig: not true }))
                {
                    completion.TrySetResult(new(ConfigPushErrors.Busy));
                    return;
                }

                var current = ConfigAuthority();
                if (current is null || authority.AdminPasswordHashBase64 != current.AdminPasswordHashBase64 ||
                    authority.AdminSaltBase64 != current.AdminSaltBase64 || authority.Iterations != current.Iterations ||
                    authority.PushIdentity?.PublicKeyBase64 != current.PushIdentity?.PublicKeyBase64)
                {
                    completion.TrySetResult(new(ConfigPushErrors.Auth));
                    return;
                }

                _transitioning = true;
                try
                {
                    Func<Task> apply;
                    if (target == ConfigPushTargets.Exam)
                    {
                        var path = Program.Profile.RunInProfile(() => PushedExamStore.Save(json, fileName, StudentExamRoot));
                        apply = async () =>
                        {
                            await ActivateConfig(path, envelope.Payload);
                            AddIncident(Lang.T("examPushed"));
                        };
                    }
                    else
                    {
                        SaveStudentDefault(json);
                        apply = () => ApplyNewDefault(envelope.Payload, fromMonitor: true);
                    }

                    completion.SetResult(new(null, () =>
                    {
                        BeginInvoke(async () => await FinishConfigAction(apply));
                        return Task.CompletedTask;
                    }));
                }
                catch
                {
                    _transitioning = false;
                    completion.SetResult(new(ConfigPushErrors.Save));
                }
            });
        }
        catch (InvalidOperationException)
        {
            completion.TrySetResult(new(ConfigPushErrors.Busy));
        }

        return completion.Task;
    }

    private async Task ActivateConfig(string path, ConfigPayload payload)
    {
        path = Path.GetFullPath(path);
        var dir = Path.GetDirectoryName(path)!;
        var logSecret = payload.LogSecretBase64;
        var logKey = Convert.ToHexString(SHA256.HashData(Convert.FromBase64String(logSecret))).ToLowerInvariant();
        if (payload.IsDefaultConfig == true)
        {
            dir = Path.Combine(Path.GetDirectoryName(StudentDefaultPath)!, "sessions", logKey);
        }
        else
        {
            var previousLog = Path.Combine(dir, "examlog.jsonl");
            var first = Program.Profile.RunInProfile(() => File.Exists(previousLog)
                ? File.ReadLines(previousLog).FirstOrDefault() : null);
            if (first is { Length: > 0 })
            {
                try
                {
                    if (JsonSerializer.Deserialize<LogEntry>(first) is not { } entry ||
                        !LogChainVerifier.Verify([entry], logSecret))
                    {
                        dir = Path.Combine(dir, "examlock-sessions", logKey);
                    }
                }
                catch (JsonException)
                {
                    dir = Path.Combine(dir, "examlock-sessions", logKey);
                }
            }
        }

        var logPath = Path.Combine(dir, "examlog.jsonl");
        var sessionPath = Path.Combine(dir, "session.lock");
        Program.Profile.RunInProfile(() =>
        {
            Directory.CreateDirectory(dir);
            if (!string.Equals(logPath, _logPath, StringComparison.OrdinalIgnoreCase))
            {
                // Check that the next session can create its log before stopping the current one.
                using var logFile = new FileStream(logPath, FileMode.OpenOrCreate, FileAccess.Write, FileShare.Read);
                using var probe = new FileStream(Path.Combine(dir, Guid.NewGuid().ToString("N") + ".tmp"),
                    FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, FileOptions.DeleteOnClose);
                probe.WriteByte(0);
                probe.Flush();
            }
        });

        if (_config is not null)
        {
            await EndCurrentSession();
        }

        _configPath = path;
        _config = payload;
        UpdateConfigLabel();
        _logPath = logPath;
        _monitorSessionId = Guid.NewGuid().ToString("N");
        _log = Program.Profile.RunInProfile(() => new SecureLogService(logPath, logSecret));
        _session = new SessionStateService(sessionPath);
        if (Program.Profile.RunInProfile(_session.HasUncleanPreviousSession))
        {
            AppendLog(LogEvents.UncleanPreviousSession);
        }

        Program.Profile.RunInProfile(_session.MarkSessionStart);
        AppendLog(LogEvents.AppStarted);
        AppendLog(LogEvents.ConfigValid);
        await StartLockdown();
    }

    private async Task EndCurrentSession()
    {
        StopMonitors();
        _audio.StopAlarm();
        if (!_submissionMode && _config is ({ DisableWifi: true } or { DisableBluetooth: true }))
        {
            await ReenableRadios();
        }

        AppendLog(LogEvents.NormalExit);
        Program.Profile.RunInProfile(() => _session?.MarkSessionCleanEnd());
        _reporter?.Dispose();
        _reporter = null;
        _reported.Clear();
        _incidentList.Items.Clear();
        _bluetoothDisabled = _wifiDisableFailed = _submissionMode = _threatActive = _redActive = _yellowActive = false;
        _shieldInitialized = false;
    }

    private void UpdateConfigLabel() => _configPathLabel.Text = _config is null ? Lang.T("notLoaded")
        : _config.IsDefaultConfig == true ? Lang.T("defaultTag") + "  " + _configPath : _configPath;

    private void AppendLog(string eventType, string? data = null) =>
        Program.Profile.RunInProfile(() => _log?.Append(eventType, data));

    private void RefreshReporter()
    {
        var savedDefault = LoadSavedDefault();
        _reporter?.Dispose();
        _reporter = null;
        if (_config?.MonitorBroadcast != true)
        {
            return;
        }

        var targets = (_config?.MonitorTargets ?? []).Concat(savedDefault?.MonitorTargets ?? []).Distinct();
        _reporter = new MonitorReporter(_logPath, _monitorSessionId, _config?.IsDefaultConfig == true, targets);
        ReportState();
        _reporter.Start();
    }
}
