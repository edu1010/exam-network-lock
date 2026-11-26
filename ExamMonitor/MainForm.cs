using System.Globalization;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using ExamShared;

namespace ExamMonitor;

public sealed class MainForm : Form
{
    private const int StaleSeconds = 20;

    private sealed class ClientRow
    {
        public string User = "";
        public string Machine = "";
        public string State = "Idle";
        public string StatusText = "";
        public DateTime LastSeen;
        public DateTime LastStatus;
        public DateTimeOffset StatusTimestamp;
        public string SessionId = "";
        public string ConfigMode = "";
        public string Address = "";
        public readonly SortedDictionary<int, LogEntry> Entries = new();
        public string Key => User + "@" + Machine;
    }

    private readonly Dictionary<string, ClientRow> _clients = new();
    private readonly MonitorListener _listener = new();
    private readonly List<Button> _flagButtons = new();
    private readonly ToolTip _help = new();
    private readonly System.Windows.Forms.Timer _refresh = new() { Interval = 1000 };
    private readonly System.Windows.Forms.Timer _refreshAddresses = new() { Interval = 30_000 };

    private readonly DataGridView _grid;
    private readonly Label _statusLabel;
    private readonly Label _addressLabel;
    private readonly Button _loadButton;
    private readonly Button _saveButton;
    private readonly Button _pushButton;
    private readonly Button _pushExamButton;

    private string? _logSecret;

    public MainForm()
    {
        Width = 980;
        MinimumSize = new Size(850, 400);
        Height = 600;
        StartPosition = FormStartPosition.CenterScreen;
        BackColor = Theme.Background;
        Font = Theme.Base;
        ForeColor = Theme.Text;

        var layout = new TableLayoutPanel
        {
            Dock = DockStyle.Fill,
            Padding = new Padding(12),
            ColumnCount = 1,
            RowCount = 4,
            BackColor = Theme.Background
        };
        layout.RowStyles.Add(new RowStyle(SizeType.Absolute, 38)); // toolbar
        layout.RowStyles.Add(new RowStyle(SizeType.Percent, 100)); // grid
        layout.RowStyles.Add(new RowStyle(SizeType.Absolute, 24)); // status
        layout.RowStyles.Add(new RowStyle(SizeType.Absolute, 38)); // LAN addresses

        // Toolbar: buttons (left) + flags (right)
        var toolbar = new TableLayoutPanel { Dock = DockStyle.Fill, ColumnCount = 3, RowCount = 1, BackColor = Theme.Background };
        toolbar.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        toolbar.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
        toolbar.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));

        var buttons = new FlowLayoutPanel { Dock = DockStyle.Fill, FlowDirection = FlowDirection.LeftToRight, AutoSize = true, WrapContents = false, BackColor = Theme.Background };
        _loadButton = new Button { AutoSize = true, Padding = new Padding(8, 4, 8, 4), Margin = new Padding(0, 2, 6, 2) };
        Theme.StyleSecondary(_loadButton);
        _loadButton.Click += (_, _) => LoadConfig();
        _saveButton = new Button { AutoSize = true, Padding = new Padding(8, 4, 8, 4), Margin = new Padding(0, 2, 0, 2) };
        Theme.StyleSecondary(_saveButton);
        _saveButton.Click += (_, _) => SaveLogs();
        buttons.Controls.Add(_loadButton);
        buttons.Controls.Add(_saveButton);
        _pushButton = new Button { AutoSize = true, Padding = new Padding(8, 4, 8, 4), Margin = new Padding(6, 2, 0, 2) };
        Theme.StyleSecondary(_pushButton);
        _pushButton.Click += async (_, _) => await PushConfigAsync(exam: false);
        _pushExamButton = new Button { AutoSize = true, Padding = new Padding(8, 4, 8, 4), Margin = new Padding(6, 2, 0, 2) };
        Theme.StyleSecondary(_pushExamButton);
        _pushExamButton.Click += async (_, _) => await PushConfigAsync(exam: true);
        buttons.Controls.Add(_pushButton);
        buttons.Controls.Add(_pushExamButton);
        toolbar.Controls.Add(buttons, 0, 0);
        toolbar.Controls.Add(BuildLanguageBar(), 2, 0);
        layout.Controls.Add(toolbar, 0, 0);

        _grid = new DataGridView
        {
            Dock = DockStyle.Fill,
            AllowUserToAddRows = false,
            AllowUserToDeleteRows = false,
            ReadOnly = true,
            RowHeadersVisible = false,
            AllowUserToResizeRows = false,
            SelectionMode = DataGridViewSelectionMode.FullRowSelect,
            MultiSelect = false,
            AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill,
            BackgroundColor = Theme.Surface,
            BorderStyle = BorderStyle.None,
            EnableHeadersVisualStyles = false,
            Font = Theme.Base
        };
        _grid.ColumnHeadersDefaultCellStyle.BackColor = Theme.Surface;
        _grid.ColumnHeadersDefaultCellStyle.ForeColor = Theme.TextMuted;
        _grid.ColumnHeadersDefaultCellStyle.Font = Theme.Bold;
        _grid.ColumnHeadersBorderStyle = DataGridViewHeaderBorderStyle.Single;
        for (var i = 0; i < 6; i++)
        {
            _grid.Columns.Add("c" + i, "");
        }

        _grid.Columns[1].FillWeight = 90;
        _grid.Columns[3].FillWeight = 50;
        _grid.Columns[4].FillWeight = 60;
        _grid.Columns[5].FillWeight = 60;
        layout.Controls.Add(_grid, 0, 1);

        _statusLabel = new Label { Dock = DockStyle.Fill, TextAlign = ContentAlignment.MiddleLeft, ForeColor = Theme.TextMuted };
        layout.Controls.Add(_statusLabel, 0, 2);
        _addressLabel = new Label { Dock = DockStyle.Fill, TextAlign = ContentAlignment.MiddleLeft, ForeColor = Theme.TextMuted };
        layout.Controls.Add(_addressLabel, 0, 3);

        Controls.Add(layout);

        _listener.StatusReceived += m => RunOnUi(() => OnStatus(m));
        _listener.LogReceived += m => RunOnUi(() => OnLog(m));

        _refresh.Tick += (_, _) => RefreshGrid();
        _refreshAddresses.Tick += (_, _) => UpdateAddresses();

        Load += (_, _) =>
        {
            TryAutoLoadConfig();
            _listener.Start();
            _refresh.Start();
            _refreshAddresses.Start();
        };
        FormClosed += (_, _) =>
        {
            _listener.Dispose();
            _refresh.Dispose();
            _refreshAddresses.Dispose();
            _help.Dispose();
        };

        ApplyLanguage();
    }

    // ----- Language -----

    private Control BuildLanguageBar()
    {
        var bar = new FlowLayoutPanel { Anchor = AnchorStyles.Right, AutoSize = true, FlowDirection = FlowDirection.LeftToRight, WrapContents = false, Margin = new Padding(0), BackColor = Theme.Background };
        foreach (var language in new[] { Language.En, Language.Ca, Language.Es })
        {
            var lang = language;
            var btn = new Button { Width = 40, Height = 26, FlatStyle = FlatStyle.Flat, Image = Flags.For(lang), ImageAlign = ContentAlignment.MiddleCenter, Margin = new Padding(4, 0, 0, 0), Cursor = Cursors.Hand, Tag = lang };
            btn.FlatAppearance.MouseOverBackColor = Theme.Background;
            btn.Click += (_, _) => { Lang.Set(lang); ApplyLanguage(); };
            _flagButtons.Add(btn);
            bar.Controls.Add(btn);
        }

        return bar;
    }

    private void ApplyLanguage()
    {
        Text = Lang.T("title");
        _loadButton.Text = Lang.T("loadBtn");
        _saveButton.Text = Lang.T("saveBtn");
        _pushButton.Text = Lang.T("pushBtn");
        _pushExamButton.Text = Lang.T("pushExamBtn");
        _help.SetToolTip(_pushButton, Lang.T("pushTip"));
        _help.SetToolTip(_pushExamButton, Lang.T("pushExamTip"));
        UpdateAddresses();
        _grid.Columns[0].HeaderText = Lang.T("colStudent");
        _grid.Columns[1].HeaderText = Lang.T("colState");
        _grid.Columns[2].HeaderText = Lang.T("colIncident");
        _grid.Columns[3].HeaderText = Lang.T("colEvents");
        _grid.Columns[4].HeaderText = Lang.T("colIntegrity");
        _grid.Columns[5].HeaderText = Lang.T("colSeen");

        foreach (var btn in _flagButtons)
        {
            var selected = (Language)btn.Tag! == Lang.Current;
            btn.FlatAppearance.BorderSize = selected ? 2 : 1;
            btn.FlatAppearance.BorderColor = selected ? Theme.Accent : Theme.Border;
        }

        SetIdleStatus();
        RefreshGrid();
    }

    // ----- Incoming messages -----

    private void OnStatus(StatusMessage m)
    {
        var row = Upsert(m.User, m.Machine);
        var now = DateTime.UtcNow;
        var statusInOrder = DateTimeOffset.TryParse(m.Timestamp, CultureInfo.InvariantCulture,
            DateTimeStyles.None, out var timestamp);
        var stillOnline = (now - row.LastStatus).TotalSeconds <= StaleSeconds;
        var sessionId = m.SessionId ?? "";
        if (stillOnline && ((statusInOrder && timestamp < row.StatusTimestamp)
            || (row.SessionId.Length > 0 && sessionId.Length == 0)))
        {
            return;
        }

        if (row.SessionId != sessionId ||
            (sessionId.Length == 0 && row.ConfigMode.Length > 0 && m.ConfigMode != row.ConfigMode))
        {
            row.Entries.Clear();
        }

        row.SessionId = sessionId;
        row.StatusTimestamp = timestamp;
        row.State = m.State;
        row.StatusText = m.StatusText;
        row.ConfigMode = m.ConfigMode ?? "";
        row.Address = m.SourceIp;
        row.LastStatus = row.LastSeen = now;
    }

    private void OnLog(LogChunkMessage m)
    {
        var sessionId = m.SessionId ?? "";
        // Status announces tagged sessions before their logs. The client rebroadcasts its
        // recent log every few seconds, so UDP chunks that arrive early can be ignored.
        if (sessionId.Length > 0 && !_clients.ContainsKey(m.User + "@" + m.Machine))
        {
            return;
        }

        var row = Upsert(m.User, m.Machine);
        if (row.SessionId != sessionId)
        {
            return;
        }

        row.LastSeen = DateTime.UtcNow;
        foreach (var e in m.Entries)
        {
            row.Entries[e.Sequence] = e;
        }
    }

    private ClientRow Upsert(string user, string machine)
    {
        var key = user + "@" + machine;
        if (!_clients.TryGetValue(key, out var row))
        {
            row = new ClientRow { User = user, Machine = machine };
            _clients[key] = row;
        }

        return row;
    }

    // ----- Grid -----

    private void RefreshGrid()
    {
        var selectedKey = _grid.CurrentRow?.Tag as string;
        _grid.Rows.Clear();

        foreach (var row in _clients.Values.OrderBy(r => r.Key, StringComparer.OrdinalIgnoreCase))
        {
            var seconds = (int)Math.Max(0, (DateTime.UtcNow - row.LastSeen).TotalSeconds);
            var stale = seconds > StaleSeconds;
            var index = _grid.Rows.Add(
                row.Key,
                row.ConfigMode == ConfigPushTargets.Default
                    ? $"{StateText(row.State)} ({Lang.T("modeDefault")})"
                    : StateText(row.State),
                row.StatusText,
                row.Entries.Count.ToString(),
                Integrity(row),
                string.Format(Lang.T("secondsAgo"), seconds));

            var gridRow = _grid.Rows[index];
            gridRow.Tag = row.Key;
            var back = stale ? Theme.Idle : StateColor(row.State);
            gridRow.DefaultCellStyle.BackColor = back;
            gridRow.DefaultCellStyle.SelectionBackColor = back; // keep the state colour when selected
            gridRow.DefaultCellStyle.SelectionForeColor = stale ? Theme.TextMuted : Theme.Text;
            if (stale)
            {
                gridRow.DefaultCellStyle.ForeColor = Theme.TextMuted;
            }

            if (row.Key == selectedKey)
            {
                gridRow.Selected = true;
            }
        }
    }

    private string StateText(string state) => state switch
    {
        "Green" => Lang.T("stGreen"),
        "Yellow" => Lang.T("stYellow"),
        "Red" => Lang.T("stRed"),
        _ => Lang.T("stIdle")
    };

    private static Color StateColor(string state) => state switch
    {
        "Green" => Theme.Green,
        "Yellow" => Theme.Amber,
        "Red" => Theme.Red,
        _ => Theme.Idle
    };

    private string Integrity(ClientRow row)
    {
        if (row.Entries.Count == 0)
        {
            return "";
        }

        if (_logSecret is null)
        {
            return Lang.T("intNoKey");
        }

        var ordered = row.Entries.Values.ToList();
        // Need a contiguous chain from sequence 1 to verify.
        if (ordered[0].Sequence != 1 || ordered[^1].Sequence != ordered.Count)
        {
            return Lang.T("intPartial");
        }

        return LogChainVerifier.Verify(ordered, _logSecret) ? Lang.T("intOk") : Lang.T("intFail");
    }

    // ----- Config (for integrity verification) -----

    private void TryAutoLoadConfig()
    {
        var candidate = Path.Combine(Environment.CurrentDirectory, "exam.config");
        if (!File.Exists(candidate))
        {
            candidate = Path.Combine(AppContext.BaseDirectory, "exam.config");
        }

        if (File.Exists(candidate))
        {
            TryLoadConfig(candidate);
        }
        else
        {
            SetIdleStatus();
        }
    }

    private void LoadConfig()
    {
        using var dialog = new OpenFileDialog
        {
            Title = Lang.T("loadBtn"),
            Filter = "Config Files (*.config)|*.config|All Files (*.*)|*.*"
        };

        if (dialog.ShowDialog(this) == DialogResult.OK)
        {
            TryLoadConfig(dialog.FileName);
        }
    }

    private void TryLoadConfig(string path)
    {
        try
        {
            var json = File.ReadAllText(path, Encoding.UTF8);
            var envelope = ConfigSerializer.DeserializeEnvelope(json);
            var payloadJson = ConfigSerializer.SerializePayload(envelope.Payload);
            if (!ConfigIntegrityService.VerifyHmac(payloadJson, envelope.HmacBase64))
            {
                _statusLabel.Text = Lang.T("configInvalid");
                return;
            }

            _logSecret = envelope.Payload.LogSecretBase64;
            _statusLabel.Text = Lang.T("configLoaded");
        }
        catch
        {
            _statusLabel.Text = Lang.T("configInvalid");
        }
    }

    private void SetIdleStatus()
    {
        _statusLabel.Text = Lang.T("listening") + "   " + (_logSecret is null ? Lang.T("noConfig") : Lang.T("configLoaded"));
    }

    private void UpdateAddresses()
    {
        try
        {
            var addresses = NetworkInterface.GetAllNetworkInterfaces()
                .Where(adapter => adapter.OperationalStatus == OperationalStatus.Up
                    && adapter.NetworkInterfaceType is not (NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel))
                .SelectMany(adapter => adapter.GetIPProperties().UnicastAddresses)
                .Select(address => address.Address)
                .Where(address => address.AddressFamily == AddressFamily.InterNetwork && !IPAddress.IsLoopback(address))
                .Distinct()
                .Select(address => address.ToString())
                .ToArray();
            _addressLabel.Text = addresses.Length == 0 ? "" :
                string.Format(Lang.T("listeningOn"), string.Join(", ", addresses), MonitorProtocol.UdpPort);
        }
        catch (NetworkInformationException)
        {
            _addressLabel.Text = "";
        }
    }

    // ----- Push config -----

    private async Task PushConfigAsync(bool exam)
    {
        var title = Lang.T(exam ? "pushExamBtn" : "pushBtn");
        using var picker = new OpenFileDialog
        {
            Title = title,
            Filter = "Config Files (*.config)|*.config|All Files (*.*)|*.*"
        };
        if (picker.ShowDialog(this) != DialogResult.OK)
        {
            return;
        }

        string json;
        try
        {
            json = File.ReadAllText(picker.FileName, Encoding.UTF8);
        }
        catch (IOException)
        {
            json = "";
        }
        catch (UnauthorizedAccessException)
        {
            json = "";
        }

        var envelope = DefaultConfigStore.TryParseSigned(json);
        if (envelope is null)
        {
            MessageBox.Show(this, Lang.T("configInvalid"), title, MessageBoxButtons.OK, MessageBoxIcon.Error);
            return;
        }

        if (exam == (envelope.Payload.IsDefaultConfig == true))
        {
            MessageBox.Show(this, Lang.T(exam ? "pushIsDefault" : "pushNotDefault"), title, MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return;
        }

        if (envelope.Payload.PushIdentity?.ProtectedKey is null ||
            string.IsNullOrWhiteSpace(envelope.Payload.PushIdentity.PublicKeyBase64))
        {
            MessageBox.Show(this, Lang.T("pushConfigUnsupported"), title, MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return;
        }

        var now = DateTime.UtcNow;
        var targets = _clients.Values
            .Where(row => (now - row.LastStatus).TotalSeconds <= StaleSeconds
                && (!exam || row.ConfigMode == ConfigPushTargets.Default))
            .Select(row => (row.Key, Address: IPAddress.TryParse(row.Address, out var address) ? address : null))
            .Where(row => row.Address is not null)
            .OrderBy(row => row.Key, StringComparer.OrdinalIgnoreCase)
            .ToArray();
        if (targets.Length == 0)
        {
            MessageBox.Show(this, Lang.T(exam ? "pushExamNoClients" : "pushNoClients"), title, MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return;
        }

        var password = AskPassword(title, string.Format(Lang.T(exam ? "pushExamPrompt" : "pushPrompt"), targets.Length));
        if (string.IsNullOrEmpty(password))
        {
            return;
        }

        _pushButton.Enabled = _pushExamButton.Enabled = false;
        _statusLabel.Text = string.Format(Lang.T("pushing"), targets.Length);
        (string Key, string? Error)[] results;
        try
        {
            var target = exam ? ConfigPushTargets.Exam : ConfigPushTargets.Default;
            var fileName = Path.GetFileName(picker.FileName);
            results = await Task.WhenAll(targets.Select(async row =>
                (row.Key, await ConfigPushSender.PushAsync(row.Address!, target, fileName, json, password))));
        }
        finally
        {
            if (!IsDisposed)
            {
                _pushButton.Enabled = _pushExamButton.Enabled = true;
            }
        }

        if (IsDisposed)
        {
            return;
        }

        var failed = results.Where(result => result.Error is not null).ToArray();
        var summary = string.Format(Lang.T(exam ? "pushExamDone" : "pushDone"), results.Length - failed.Length, results.Length);
        var details = new StringBuilder(summary);
        foreach (var failure in failed)
        {
            details.AppendLine().Append(failure.Key).Append(" - ").Append(PushErrorText(failure.Error!));
        }

        _statusLabel.Text = summary;
        MessageBox.Show(this, details.ToString(), title, MessageBoxButtons.OK,
            failed.Length == 0 ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
    }

    private string? AskPassword(string title, string prompt)
    {
        using var dialog = new Form
        {
            Text = title,
            ClientSize = new Size(440, 134),
            FormBorderStyle = FormBorderStyle.FixedDialog,
            StartPosition = FormStartPosition.CenterParent,
            MinimizeBox = false,
            MaximizeBox = false,
            ShowInTaskbar = false,
            BackColor = Theme.Background,
            ForeColor = Theme.Text,
            Font = Theme.Base
        };
        var layout = new TableLayoutPanel { Dock = DockStyle.Fill, Padding = new Padding(12), ColumnCount = 1, RowCount = 3 };
        layout.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
        var label = new Label { Text = prompt, Dock = DockStyle.Fill };
        var entry = new TextBox { UseSystemPasswordChar = true, Dock = DockStyle.Fill, AccessibleName = prompt };
        var buttons = new FlowLayoutPanel { AutoSize = true, Dock = DockStyle.Fill, FlowDirection = FlowDirection.RightToLeft };
        var send = new Button { Text = Lang.T("pushSend"), AutoSize = true, DialogResult = DialogResult.OK };
        var cancel = new Button { Text = Lang.T("cancel"), AutoSize = true, DialogResult = DialogResult.Cancel };
        Theme.StyleSecondary(send);
        Theme.StyleSecondary(cancel);
        buttons.Controls.Add(cancel);
        buttons.Controls.Add(send);
        layout.Controls.Add(label, 0, 0);
        layout.Controls.Add(entry, 0, 1);
        layout.Controls.Add(buttons, 0, 2);
        dialog.Controls.Add(layout);
        dialog.AcceptButton = send;
        dialog.CancelButton = cancel;
        dialog.ActiveControl = entry;
        return dialog.ShowDialog(this) == DialogResult.OK ? entry.Text : null;
    }

    private static string PushErrorText(string error) => Lang.T(error switch
    {
        ConfigPushErrors.Auth => "pushErrAuth",
        ConfigPushErrors.Invalid => "configInvalid",
        ConfigPushErrors.NoAuthority => "pushErrNoConfig",
        ConfigPushErrors.Save => "pushErrSave",
        ConfigPushErrors.Busy => "pushErrBusy",
        ConfigPushErrors.WrongKind => "pushErrKind",
        ConfigPushErrors.Unsupported => "pushErrUnsupported",
        _ => "pushErrUnreachable"
    });

    // ----- Save -----

    private void SaveLogs()
    {
        using var dialog = new FolderBrowserDialog { Description = Lang.T("saveBtn") };
        if (dialog.ShowDialog(this) != DialogResult.OK)
        {
            return;
        }

        foreach (var row in _clients.Values)
        {
            if (row.Entries.Count == 0)
            {
                continue;
            }

            var safe = string.Join("_", row.Key.Split(Path.GetInvalidFileNameChars()));
            var file = Path.Combine(dialog.SelectedPath, $"examlog_{safe}.jsonl");
            var sb = new StringBuilder();
            foreach (var e in row.Entries.Values)
            {
                sb.AppendLine(JsonSerializer.Serialize(e));
            }

            try
            {
                File.WriteAllText(file, sb.ToString(), Encoding.UTF8);
            }
            catch
            {
                // skip files that fail to write
            }
        }

        _statusLabel.Text = string.Format(Lang.T("savedTo"), dialog.SelectedPath);
    }

    // ----- Helpers -----

    private void RunOnUi(Action action)
    {
        if (IsDisposed)
        {
            return;
        }

        try
        {
            if (InvokeRequired)
            {
                BeginInvoke(action);
            }
            else
            {
                action();
            }
        }
        catch (ObjectDisposedException)
        {
        }
        catch (InvalidOperationException)
        {
        }
    }
}
