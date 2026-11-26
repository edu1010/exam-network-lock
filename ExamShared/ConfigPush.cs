using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;

namespace ExamShared;

/// <summary>
/// The student client's "default" (base) config: a signed exam.config kept in the user's profile
/// that the client loads on every start when no exam config is given. It carries the teacher
/// monitor IPs, so the monitor sees the student as soon as the app opens; the real exam config can
/// still be opened on top of it.
/// </summary>
public static class DefaultConfigStore
{
    public static string FilePath => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData, Environment.SpecialFolderOption.DoNotVerify),
        "ExamLock", "default.config");

    /// <summary>Parses a config file's text and checks its signature; null if it is not a valid config.</summary>
    public static ConfigEnvelope? TryParseSigned(string json)
    {
        try
        {
            var envelope = ConfigSerializer.DeserializeEnvelope(json);
            var payloadJson = ConfigSerializer.SerializePayload(envelope.Payload);
            return ConfigIntegrityService.VerifyHmac(payloadJson, envelope.HmacBase64) ? envelope : null;
        }
        catch
        {
            return null;
        }
    }

    public static ConfigPayload? TryLoad(string? path = null)
    {
        try
        {
            path ??= FilePath;
            var payload = TryParseSigned(File.ReadAllText(path, Encoding.UTF8))?.Payload;
            return payload?.IsDefaultConfig == true ? payload : null;
        }
        catch
        {
            return null;
        }
    }

    public static void Save(string json, string? path = null)
    {
        path ??= FilePath;
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        var temp = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
        try
        {
            File.WriteAllText(temp, json, Encoding.UTF8);
            File.Move(temp, path, overwrite: true);
        }
        finally
        {
            File.Delete(temp);
        }
    }
}

/// <summary>
/// Exam configs pushed from the monitor. Each one gets its own visible folder (its log and, in the
/// "where exam.config is" mode, the work folder live next to it). They are never searched at start
/// up, so the next launch goes back to the default config.
/// </summary>
public static class PushedExamStore
{
    public static string Root => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.UserProfile, Environment.SpecialFolderOption.DoNotVerify), "ExamLock");

    /// <summary>Saves to ~/ExamLock/&lt;name&gt;_&lt;date&gt;/exam.config and returns that path.</summary>
    public static string Save(string json, string fileName, string? root = null)
    {
        var name = Path.GetFileNameWithoutExtension(Path.GetFileName(fileName ?? ""));
        name = string.Concat(name.Where(c => char.IsLetterOrDigit(c) || c is '-' or '_'));
        if (name.Length == 0 || name.Equals("exam", StringComparison.OrdinalIgnoreCase))
        {
            name = "exam";
        }

        var folder = Path.Combine(root ?? Root, $"{name[..Math.Min(name.Length, 60)]}_{DateTime.Now:yyyy-MM-dd_HH-mm-ss}_{Guid.NewGuid():N}");
        Directory.CreateDirectory(folder);
        var path = Path.Combine(folder, "exam.config");
        File.WriteAllText(path, json, Encoding.UTF8);
        return path;
    }
}

/// <summary>What a push installs on the student.</summary>
public static class ConfigPushTargets
{
    public const string Default = "default"; // replaces the saved default config
    public const string Exam = "exam";       // starts this exam now; the default stays for the next launch
}

public static class ConfigPushErrors
{
    public const string Auth = "auth";             // wrong password B
    public const string Invalid = "invalid";       // pushed file is not a signed config
    public const string NoAuthority = "noconfig";  // client has no config to check the password against
    public const string Save = "save";             // client could not write the file
    public const string Busy = "busy";             // exam push to a client already running an exam
    public const string WrongKind = "kind";        // default config sent as exam, or the other way round
    public const string Unreachable = "unreachable";
    public const string Unsupported = "unsupported";
}

public sealed record ConfigPushAcceptance(string? Error, Func<Task>? StartAfterReply = null);

/// <summary>The verification key and the password-protected signing key for one configuration.</summary>
public sealed class ConfigPushIdentity
{
    public string PublicKeyBase64 { get; init; } = "";
    public ConfigPushProtectedKey ProtectedKey { get; init; } = new();

    public static ConfigPushIdentity Create(string password)
    {
        using var signer = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var signingKey = signer.ExportPkcs8PrivateKey();
        try
        {
            return new ConfigPushIdentity
            {
                PublicKeyBase64 = Convert.ToBase64String(signer.ExportSubjectPublicKeyInfo()),
                ProtectedKey = ConfigPushProtectedKey.Encrypt(signingKey, password)
            };
        }
        finally
        {
            CryptographicOperations.ZeroMemory(signingKey);
        }
    }

    internal bool Verify(byte[] message, string signatureBase64)
    {
        try
        {
            var keyBytes = ConfigPushProtocol.DecodeBase64(PublicKeyBase64, 128);
            var signature = ConfigPushProtocol.DecodeBase64(signatureBase64, 64, 64);
            if (keyBytes is null || signature is null)
            {
                return false;
            }

            using var verifier = ECDsa.Create();
            verifier.ImportSubjectPublicKeyInfo(keyBytes, out var bytesRead);
            return bytesRead == keyBytes.Length
                && verifier.ExportParameters(false).Curve.Oid.Value == ECCurve.NamedCurves.nistP256.Oid.Value
                && verifier.VerifyData(message, signature, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
        }
        catch (Exception ex) when (ex is CryptographicException or FormatException or ArgumentException)
        {
            return false;
        }
    }
}

/// <summary>Encrypted PKCS#8 signing key, with its own salt and authenticated encryption parameters.</summary>
public sealed class ConfigPushProtectedKey
{
    private const int Iterations = 600_000;
    private const int SaltLength = 16;
    private const int NonceLength = 12;
    private const int KeyLength = 32;
    private const int TagLength = 16;

    public string SaltBase64 { get; init; } = "";
    public string NonceBase64 { get; init; } = "";
    public string CiphertextBase64 { get; init; } = "";
    public string TagBase64 { get; init; } = "";

    internal static ConfigPushProtectedKey Encrypt(byte[] signingKey, string password)
    {
        var salt = RandomNumberGenerator.GetBytes(SaltLength);
        var nonce = RandomNumberGenerator.GetBytes(NonceLength);
        var ciphertext = new byte[signingKey.Length];
        var tag = new byte[TagLength];
        var key = DeriveKey(password, salt);
        try
        {
            using var cipher = new AesGcm(key, TagLength);
            cipher.Encrypt(nonce, signingKey, ciphertext, tag);
            return new ConfigPushProtectedKey
            {
                SaltBase64 = Convert.ToBase64String(salt),
                NonceBase64 = Convert.ToBase64String(nonce),
                CiphertextBase64 = Convert.ToBase64String(ciphertext),
                TagBase64 = Convert.ToBase64String(tag)
            };
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    internal byte[]? Sign(byte[] message, string password)
    {
        var salt = ConfigPushProtocol.DecodeBase64(SaltBase64, SaltLength, SaltLength);
        var nonce = ConfigPushProtocol.DecodeBase64(NonceBase64, NonceLength, NonceLength);
        var ciphertext = ConfigPushProtocol.DecodeBase64(CiphertextBase64, 512, 32);
        var tag = ConfigPushProtocol.DecodeBase64(TagBase64, TagLength, TagLength);
        if (salt is null || nonce is null || ciphertext is null || tag is null)
        {
            return null;
        }

        var key = DeriveKey(password, salt);
        var signingKey = new byte[ciphertext.Length];
        try
        {
            using var cipher = new AesGcm(key, TagLength);
            cipher.Decrypt(nonce, ciphertext, tag, signingKey);
            using var signer = ECDsa.Create();
            signer.ImportPkcs8PrivateKey(signingKey, out var bytesRead);
            return bytesRead == signingKey.Length
                && signer.ExportParameters(false).Curve.Oid.Value == ECCurve.NamedCurves.nistP256.Oid.Value
                ? signer.SignData(message, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation)
                : null;
        }
        catch (CryptographicException)
        {
            return null;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(signingKey);
        }
    }

    private static byte[] DeriveKey(string password, byte[] salt) =>
        Rfc2898DeriveBytes.Pbkdf2(password, salt, Iterations, HashAlgorithmName.SHA256, KeyLength);
}

/// <summary>
/// Monitor → student push of a config (new default, or an exam to start) over TCP (<see cref="MonitorProtocol.ConfigPushPort"/>).
/// The monitor unlocks a protected signing key with the existing config's password B and signs
/// the request and a fresh challenge. The client verifies with its existing config's public key.
/// Messages are single JSON lines.
/// </summary>
internal static class ConfigPushProtocol
{
    public const int MaxLineBytes = 1024 * 1024;
    public static readonly TimeSpan Timeout = TimeSpan.FromSeconds(15);
    public const int NonceLength = 32;
    public const string ChallengeKind = "challenge-v2";
    public const string RequestKind = "push-v2";

    public sealed class Challenge
    {
        public string Kind { get; init; } = ChallengeKind;
        public ConfigPushProtectedKey? ProtectedKey { get; init; }
        public string NonceBase64 { get; init; } = "";
    }

    public sealed class Request
    {
        public string Kind { get; init; } = RequestKind;
        public string Target { get; init; } = ConfigPushTargets.Default;
        public string FileName { get; init; } = "";
        public string ConfigJson { get; init; } = "";
        public string SignatureBase64 { get; init; } = "";
    }

    public sealed class Result
    {
        public string Kind { get; init; } = "result";
        public bool Ok { get; init; }
        public string Error { get; init; } = "";
    }

    public static byte[] SignedMessage(byte[] nonce, string target, string fileName, string configJson)
    {
        using var message = new MemoryStream();
        using var writer = new BinaryWriter(message, new UTF8Encoding(false, true), leaveOpen: true);
        writer.Write(RequestKind);
        writer.Write(nonce);
        writer.Write(target);
        writer.Write(fileName);
        writer.Write(configJson);
        writer.Flush();
        return message.ToArray();
    }

    public static byte[]? DecodeBase64(string? text, int maxBytes, int minBytes = 1)
    {
        if (text is null || text.Length > ((maxBytes + 2) / 3) * 4)
        {
            return null;
        }

        var buffer = new byte[maxBytes];
        if (!Convert.TryFromBase64String(text, buffer, out var bytesWritten) || bytesWritten < minBytes
            || !text.Equals(Convert.ToBase64String(buffer, 0, bytesWritten), StringComparison.Ordinal))
        {
            return null;
        }

        return buffer[..bytesWritten];
    }

    public static async Task WriteAsync(Stream stream, object message, CancellationToken ct)
    {
        var bytes = MonitorProtocol.Serialize(message);
        if (bytes.Length > MaxLineBytes)
        {
            throw new InvalidDataException("Configuration push message exceeds the size limit.");
        }

        await stream.WriteAsync(bytes, ct);
        await stream.WriteAsync(new[] { (byte)'\n' }, ct);
    }

    /// <summary>Reads '\n'-terminated lines with a size cap (StreamReader.ReadLine has none).</summary>
    public sealed class LineReader(Stream stream)
    {
        private readonly byte[] _buffer = new byte[8192];
        private int _start;
        private int _end;

        public async Task<byte[]?> ReadAsync(CancellationToken ct)
        {
            using var line = new MemoryStream();
            while (true)
            {
                if (_start == _end)
                {
                    _start = 0;
                    _end = await stream.ReadAsync(_buffer, ct);
                    if (_end == 0)
                    {
                        return null;
                    }
                }

                var newline = Array.IndexOf(_buffer, (byte)'\n', _start, _end - _start);
                var stop = newline < 0 ? _end : newline;
                line.Write(_buffer, _start, stop - _start);
                if (line.Length > MaxLineBytes)
                {
                    return null;
                }

                _start = newline < 0 ? _end : newline + 1;
                if (newline >= 0)
                {
                    return line.ToArray();
                }
            }
        }
    }
}

/// <summary>Student side: accepts config pushes (new default or exam to start) from the teacher's monitor.</summary>
public sealed class ConfigPushReceiver : IDisposable
{
    private readonly TcpListener _listener = new(IPAddress.Any, MonitorProtocol.ConfigPushPort);
    private readonly Func<ConfigPayload?> _authority;
    private readonly Func<ConfigPayload, string, ConfigEnvelope, string, string, CancellationToken, Task<ConfigPushAcceptance>> _accept;
    private volatile bool _running;

    /// <param name="authority">Config whose password B authorizes a push (normally the saved default).</param>
    /// <param name="accept">Rechecks the authority and reserves and saves the change. Activation runs after the reply, before disabling a radio can interrupt it.</param>
    public ConfigPushReceiver(Func<ConfigPayload?> authority,
        Func<ConfigPayload, string, ConfigEnvelope, string, string, CancellationToken, Task<ConfigPushAcceptance>> accept)
    {
        _authority = authority;
        _accept = accept;
    }

    public void Start()
    {
        _listener.Start();
        _running = true;
        _ = Task.Run(AcceptLoopAsync);
    }

    private async Task AcceptLoopAsync()
    {
        while (_running)
        {
            TcpClient client;
            try
            {
                client = await _listener.AcceptTcpClientAsync();
            }
            catch
            {
                if (!_running)
                {
                    return;
                }

                continue;
            }

            _ = HandleAsync(client);
        }
    }

    private async Task HandleAsync(TcpClient client)
    {
        using var _ = client;
        using var cts = new CancellationTokenSource(ConfigPushProtocol.Timeout);
        try
        {
            var stream = client.GetStream();
            var authority = _authority();
            if (authority is null)
            {
                await Reply(stream, ConfigPushErrors.NoAuthority, cts.Token);
                return;
            }

            var identity = authority.PushIdentity;
            if (identity?.ProtectedKey is null || string.IsNullOrWhiteSpace(identity.PublicKeyBase64))
            {
                await Reply(stream, ConfigPushErrors.Unsupported, cts.Token);
                return;
            }

            var nonce = RandomNumberGenerator.GetBytes(ConfigPushProtocol.NonceLength);
            await ConfigPushProtocol.WriteAsync(stream, new ConfigPushProtocol.Challenge
            {
                ProtectedKey = identity.ProtectedKey,
                NonceBase64 = Convert.ToBase64String(nonce)
            }, cts.Token);

            var line = await new ConfigPushProtocol.LineReader(stream).ReadAsync(cts.Token);
            var request = line is null ? null : MonitorProtocol.Deserialize<ConfigPushProtocol.Request>(line);
            if (line is null)
            {
                return;
            }

            if (MonitorProtocol.KindOf(line) != ConfigPushProtocol.RequestKind)
            {
                await Reply(stream, ConfigPushErrors.Unsupported, cts.Token);
                return;
            }

            if (request is null || request.Target is null || request.FileName is null || request.ConfigJson is null
                || !identity.Verify(ConfigPushProtocol.SignedMessage(nonce, request.Target, request.FileName, request.ConfigJson), request.SignatureBase64))
            {
                await Reply(stream, ConfigPushErrors.Auth, cts.Token);
                return;
            }

            var pushed = DefaultConfigStore.TryParseSigned(request.ConfigJson);
            if (pushed is null)
            {
                await Reply(stream, ConfigPushErrors.Invalid, cts.Token);
                return;
            }

            var exam = request.Target == ConfigPushTargets.Exam;
            if ((request.Target != ConfigPushTargets.Default && !exam) || exam == (pushed.Payload.IsDefaultConfig == true))
            {
                await Reply(stream, ConfigPushErrors.WrongKind, cts.Token);
                return;
            }

            if (pushed.Payload.PushIdentity?.ProtectedKey is null || string.IsNullOrWhiteSpace(pushed.Payload.PushIdentity.PublicKeyBase64))
            {
                await Reply(stream, ConfigPushErrors.Unsupported, cts.Token);
                return;
            }

            var result = await _accept(authority, request.Target, pushed, request.ConfigJson, request.FileName, cts.Token);
            try
            {
                await Reply(stream, result.Error ?? "", cts.Token);
            }
            finally
            {
                if (result.StartAfterReply is not null)
                {
                    await result.StartAfterReply();
                }
            }
        }
        catch
        {
            // Malformed request, timeout or dropped connection: nothing to do.
        }
    }

    private static Task Reply(Stream stream, string error, CancellationToken ct) =>
        ConfigPushProtocol.WriteAsync(stream, new ConfigPushProtocol.Result { Ok = error.Length == 0, Error = error }, ct);

    public void Dispose()
    {
        _running = false;
        _listener.Stop();
    }
}

/// <summary>Teacher side: sends a config to one student, as its new default or as an exam to start.</summary>
public static class ConfigPushSender
{
    /// <param name="target">One of <see cref="ConfigPushTargets"/>.</param>
    /// <param name="fileName">Original file name; names the student's exam folder.</param>
    /// <returns>Null on success, otherwise one of <see cref="ConfigPushErrors"/>.</returns>
    public static async Task<string?> PushAsync(IPAddress address, string target, string fileName, string configJson, string password)
    {
        using var cts = new CancellationTokenSource(ConfigPushProtocol.Timeout);
        try
        {
            using var client = new TcpClient();
            await client.ConnectAsync(address, MonitorProtocol.ConfigPushPort, cts.Token);
            var stream = client.GetStream();
            var reader = new ConfigPushProtocol.LineReader(stream);

            var line = await reader.ReadAsync(cts.Token);
            if (line is null)
            {
                return ConfigPushErrors.Unreachable;
            }

            if (MonitorProtocol.KindOf(line) == "result")
            {
                return MonitorProtocol.Deserialize<ConfigPushProtocol.Result>(line)?.Error ?? ConfigPushErrors.Unreachable;
            }

            if (MonitorProtocol.KindOf(line) != ConfigPushProtocol.ChallengeKind)
            {
                return ConfigPushErrors.Unsupported;
            }

            var challenge = MonitorProtocol.Deserialize<ConfigPushProtocol.Challenge>(line);
            if (challenge?.ProtectedKey is null)
            {
                return ConfigPushErrors.Unsupported;
            }

            var nonce = ConfigPushProtocol.DecodeBase64(challenge.NonceBase64,
                ConfigPushProtocol.NonceLength, ConfigPushProtocol.NonceLength);
            if (nonce is null)
            {
                return ConfigPushErrors.Unsupported;
            }

            var message = ConfigPushProtocol.SignedMessage(nonce, target, fileName, configJson);
            var signature = await Task.Run(() => challenge.ProtectedKey.Sign(message, password), cts.Token);
            if (signature is null)
            {
                return ConfigPushErrors.Auth;
            }
            await ConfigPushProtocol.WriteAsync(stream, new ConfigPushProtocol.Request
            {
                Target = target,
                FileName = fileName,
                ConfigJson = configJson,
                SignatureBase64 = Convert.ToBase64String(signature)
            }, cts.Token);

            line = await reader.ReadAsync(cts.Token);
            var result = line is null ? null : MonitorProtocol.Deserialize<ConfigPushProtocol.Result>(line);
            return result?.Kind != "result" ? ConfigPushErrors.Unreachable : result.Ok ? null : result.Error;
        }
        catch
        {
            return ConfigPushErrors.Unreachable;
        }
    }
}
