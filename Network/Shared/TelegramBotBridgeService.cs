using Microsoft.EntityFrameworkCore;
using ModuloCrypto.Core.Data;
using ModuloCrypto.Core.Models;
using ModuloCrypto.Core.Services;
using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Threading.Channels;

namespace ModuloCrypto.Network.Shared;

public enum TelegramRuntimeStatus
{
    Desactivado,
    Conectando,
    Escuchando,
    ErrorRed,
    SinInternet
}

/// <summary>
/// Cliente puente no bloqueante y desacoplado hacia la API oficial de Telegram Bot (@Cryto444_bot).
/// Opera vía HttpClient puro (0 paquetes NuGet adicionales) sin degradar la red LAN ni bloquear la UI.
/// </summary>
public sealed class TelegramBotBridgeService : IDisposable
{
    private const int LongPollSeconds = 28;
    private const int MaxTelegramTextLength = 3500;
    private const long MaxTelegramDocumentBytes = 49L * 1024 * 1024;

    private static readonly int[] BackoffSeconds = [2, 5, 15, 30];

    private static readonly HashSet<string> BinaryExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp", ".ico", ".tiff",
        ".pdf", ".zip", ".7z", ".rar", ".gz", ".tar",
        ".exe", ".dll", ".bin", ".dat", ".db", ".sqlite",
        ".mp3", ".wav", ".mp4", ".avi", ".mkv", ".mov", ".doc", ".docx", ".xls", ".xlsx"
    };

    public static TelegramBotBridgeService Instance { get; } = new TelegramBotBridgeService();

    private readonly string? _customConfigPath;
    private readonly string? _customDbPath;
    private readonly bool _ownsHandler;
    private readonly HttpMessageHandler _httpHandler;
    private readonly HttpClient _pollClient;
    private readonly HttpClient _sendClient;

    private readonly SemaphoreSlim _lifecycleLock = new(1, 1);
    private readonly object _pairingLock = new();
    private readonly object _pendingKeyLock = new();

    private Channel<Func<CancellationToken, Task>>? _outboundChannel;
    private CancellationTokenSource? _runCts;
    private Task? _pollTask;
    private Task? _senderTask;
    private bool _eventsSubscribed;
    private long _lastUpdateOffset;

    private byte[]? _pairingCodeUtf8;
    private DateTime _pairingExpiresUtc;
    private int _pairingFailedAttempts;

    private PendingKeyCapture? _pendingKeyRequest;
    private bool _disposed;

    private sealed record PendingKeyCapture(
        int SolicitudId,
        string AlgorithmCode,
        string PrimaryFieldName,
        DateTime ExpiresAtUtc,
        SecretPromptSpec? Spec);

    public TelegramRuntimeStatus Status { get; private set; } = TelegramRuntimeStatus.Desactivado;
    public string StatusText { get; private set; } = "Desactivado";
    public string? BotUsername { get; private set; }

    public event Action<TelegramRuntimeStatus, string>? OnBridgeStatusChanged;

    public TelegramBotBridgeService()
        : this(null, null, null)
    {
    }

    internal TelegramBotBridgeService(
        string? customConfigPath,
        string? customDbPath,
        HttpMessageHandler? customHandler = null)
    {
        _customConfigPath = customConfigPath;
        _customDbPath = customDbPath;

        if (customHandler != null)
        {
            _httpHandler = customHandler;
            _ownsHandler = false;
        }
        else
        {
            _httpHandler = new SocketsHttpHandler
            {
                PooledConnectionLifetime = TimeSpan.FromMinutes(2),
                ConnectTimeout = TimeSpan.FromSeconds(10)
            };
            _ownsHandler = true;
        }

        _pollClient = new HttpClient(_httpHandler, disposeHandler: false)
        {
            Timeout = Timeout.InfiniteTimeSpan
        };

        _sendClient = new HttpClient(_httpHandler, disposeHandler: false)
        {
            Timeout = TimeSpan.FromSeconds(18)
        };
    }

    private TelegramBotSettings LoadSettings() => TelegramConfigStore.Load(_customConfigPath);

    private void SaveSettings(TelegramBotSettings settings) => TelegramConfigStore.Save(settings, _customConfigPath);

    private AppDbContext OpenDb() =>
        string.IsNullOrWhiteSpace(_customDbPath)
            ? new AppDbContext()
            : new AppDbContext(_customDbPath);

    private void SetStatus(TelegramRuntimeStatus status, string text)
    {
        Status = status;
        StatusText = text;
        OnBridgeStatusChanged?.Invoke(status, text);
    }

    public async Task StartAsync(CancellationToken ct = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);

        await _lifecycleLock.WaitAsync(ct).ConfigureAwait(false);
        try
        {
            var settings = LoadSettings();
            if (!settings.Enabled || string.IsNullOrWhiteSpace(settings.BotToken))
            {
                await StopLockedAsync().ConfigureAwait(false);
                SetStatus(TelegramRuntimeStatus.Desactivado,
                    string.IsNullOrWhiteSpace(settings.BotToken) ? "Desactivado (sin token)" : "Desactivado");
                return;
            }

            if (_runCts != null && !_runCts.IsCancellationRequested)
                return;

            _runCts = new CancellationTokenSource();
            _outboundChannel = Channel.CreateBounded<Func<CancellationToken, Task>>(
                new BoundedChannelOptions(50)
                {
                    SingleReader = true,
                    SingleWriter = false,
                    FullMode = BoundedChannelFullMode.DropOldest
                });

            SubscribeDomainEvents();
            SetStatus(TelegramRuntimeStatus.Conectando, "Conectando con api.telegram.org...");

            CancellationToken runToken = _runCts.Token;
            _senderTask = Task.Run(() => RunOutboundWorkerAsync(_outboundChannel.Reader, runToken), runToken);
            _pollTask = Task.Run(() => RunPollingLoopAsync(runToken), runToken);
        }
        finally
        {
            _lifecycleLock.Release();
        }
    }

    public async Task StopAsync()
    {
        if (_disposed) return;

        await _lifecycleLock.WaitAsync().ConfigureAwait(false);
        try
        {
            await StopLockedAsync().ConfigureAwait(false);
            SetStatus(TelegramRuntimeStatus.Desactivado, "Desactivado");
        }
        finally
        {
            _lifecycleLock.Release();
        }
    }

    private async Task StopLockedAsync()
    {
        UnsubscribeDomainEvents();
        ClearPendingKeyRequest();

        if (_outboundChannel != null)
            _outboundChannel.Writer.TryComplete();

        if (_runCts != null)
        {
            try { _runCts.Cancel(); } catch { }
        }

        var tasksToAwait = new List<Task>(2);
        if (_pollTask != null) tasksToAwait.Add(_pollTask);
        if (_senderTask != null) tasksToAwait.Add(_senderTask);

        if (tasksToAwait.Count > 0)
        {
            try
            {
                await Task.WhenAny(Task.WhenAll(tasksToAwait), Task.Delay(2500)).ConfigureAwait(false);
            }
            catch { }
        }

        _pollTask = null;
        _senderTask = null;
        _outboundChannel = null;

        try { _runCts?.Dispose(); } catch { }
        _runCts = null;
    }

    private void SubscribeDomainEvents()
    {
        if (_eventsSubscribed) return;
        NodeRuntimeState.OnPacketReceived += HandlePacketReceived;
        PacketWorkflowService.OnPacketDecrypted += HandlePacketDecrypted;
        _eventsSubscribed = true;
    }

    private void UnsubscribeDomainEvents()
    {
        if (!_eventsSubscribed) return;
        NodeRuntimeState.OnPacketReceived -= HandlePacketReceived;
        PacketWorkflowService.OnPacketDecrypted -= HandlePacketDecrypted;
        _eventsSubscribed = false;
    }

    public async Task<(bool Ok, string? BotUsername, string Message)> ValidateTokenAsync(
        string token,
        CancellationToken ct = default)
    {
        string cleanToken = (token ?? string.Empty).Trim();
        if (string.IsNullOrWhiteSpace(cleanToken))
            return (false, null, "Ingresa el Bot Token de Telegram antes de validar.");

        try
        {
            using var reqCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            reqCts.CancelAfter(TimeSpan.FromSeconds(12));

            string url = $"https://api.telegram.org/bot{cleanToken}/getMe";
            using var resp = await _sendClient.GetAsync(url, reqCts.Token).ConfigureAwait(false);
            string body = await resp.Content.ReadAsStringAsync(reqCts.Token).ConfigureAwait(false);

            if (!resp.IsSuccessStatusCode)
            {
                return (false, null, resp.StatusCode == HttpStatusCode.Unauthorized
                    ? "Token rechazado por Telegram (HTTP 401 Unauthorized)."
                    : $"Telegram respondió HTTP {(int)resp.StatusCode}.");
            }

            using var doc = JsonDocument.Parse(body);
            if (!doc.RootElement.TryGetProperty("ok", out var okEl) || !okEl.GetBoolean())
                return (false, null, "Telegram devolvió ok=false al consultar getMe.");

            string? username = null;
            if (doc.RootElement.TryGetProperty("result", out var resEl) &&
                resEl.TryGetProperty("username", out var userEl))
            {
                username = userEl.GetString();
            }

            BotUsername = string.IsNullOrWhiteSpace(username) ? BotUsername : "@" + username.TrimStart('@');
            return (true, BotUsername, $"Token válido ({BotUsername ?? "Bot verificado"}).");
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
        {
            return (false, null, $"Sin conexión a api.telegram.org: {SanitizeTokenForLog(ex.Message, cleanToken)}");
        }
        catch (Exception ex)
        {
            return (false, null, $"Error validando token: {SanitizeTokenForLog(ex.Message, cleanToken)}");
        }
    }

    public (string Code, DateTime ExpiresAtUtc) GeneratePairingCode()
    {
        int numeric = RandomNumberGenerator.GetInt32(100000, 1000000);
        string code = numeric.ToString("D6", CultureInfo.InvariantCulture);

        lock (_pairingLock)
        {
            ClearPairingCodeLocked();
            _pairingCodeUtf8 = Encoding.UTF8.GetBytes(code);
            _pairingExpiresUtc = DateTime.UtcNow.AddMinutes(3);
            _pairingFailedAttempts = 0;
            return (code, _pairingExpiresUtc);
        }
    }

    internal bool TryConsumePairingCode(string? candidate)
    {
        if (string.IsNullOrWhiteSpace(candidate))
            return false;

        byte[] candidateBytes = Encoding.UTF8.GetBytes(candidate.Trim());
        try
        {
            lock (_pairingLock)
            {
                if (_pairingCodeUtf8 == null || _pairingCodeUtf8.Length == 0 || DateTime.UtcNow > _pairingExpiresUtc)
                {
                    ClearPairingCodeLocked();
                    return false;
                }

                bool matches = candidateBytes.Length == _pairingCodeUtf8.Length &&
                               CryptographicOperations.FixedTimeEquals(_pairingCodeUtf8, candidateBytes);
                if (matches)
                {
                    ClearPairingCodeLocked();
                    return true;
                }

                _pairingFailedAttempts++;
                if (_pairingFailedAttempts >= 5)
                    ClearPairingCodeLocked();

                return false;
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(candidateBytes);
        }
    }

    private void ClearPairingCodeLocked()
    {
        if (_pairingCodeUtf8 != null)
        {
            CryptographicOperations.ZeroMemory(_pairingCodeUtf8);
            _pairingCodeUtf8 = null;
        }
        _pairingFailedAttempts = 0;
    }

    private void ClearPendingKeyRequest()
    {
        lock (_pendingKeyLock)
        {
            _pendingKeyRequest = null;
        }
    }

    public async Task UnlinkAsync()
    {
        ClearPendingKeyRequest();
        lock (_pairingLock)
        {
            ClearPairingCodeLocked();
        }

        var settings = LoadSettings();
        settings.AuthorizedChatId = null;
        settings.AuthorizedUsername = null;
        settings.Enabled = false;
        SaveSettings(settings);

        await StopAsync().ConfigureAwait(false);
    }

    public async Task SetEnabledAsync(bool enabled)
    {
        var settings = LoadSettings();
        settings.Enabled = enabled;
        SaveSettings(settings);

        if (enabled)
            await StartAsync().ConfigureAwait(false);
        else
            await StopAsync().ConfigureAwait(false);
    }

    public async Task<(bool Ok, string Message)> TestNotificationAsync()
    {
        var settings = LoadSettings();
        if (string.IsNullOrWhiteSpace(settings.BotToken))
            return (false, "Configura primero un Bot Token válido.");

        if (!settings.AuthorizedChatId.HasValue)
            return (false, "Vincula primero tu celular con 'Vincular Celular' antes de probar notificaciones.");

        string msg =
            $"🧪 Prueba de notificación desde ModuloCrypto\n" +
            $"Nodo: {NodeRuntimeState.CurrentNodeId} (v{NodeRuntimeState.ProtocolVersion})\n" +
            $"IP local: {NodeRuntimeState.LocalIpAddress}:{NodeRuntimeState.ApiPort}\n" +
            $"Hora: {DateTime.Now:dd/MM/yyyy HH:mm:ss}";

        bool sent = await SendMessageDirectAsync(settings.BotToken, settings.AuthorizedChatId.Value, msg, null, CancellationToken.None)
            .ConfigureAwait(false);

        return sent
            ? (true, $"Notificación enviada al chat {settings.AuthorizedChatId.Value}.")
            : (false, "No se pudo enviar el mensaje de prueba. Revisa la conexión a Internet y el token.");
    }

    private void EnqueueSend(Func<CancellationToken, Task> work)
    {
        var channel = _outboundChannel;
        if (channel == null) return;
        channel.Writer.TryWrite(work);
    }

    private async Task RunOutboundWorkerAsync(ChannelReader<Func<CancellationToken, Task>> reader, CancellationToken ct)
    {
        try
        {
            await foreach (var job in reader.ReadAllAsync(ct).ConfigureAwait(false))
            {
                try
                {
                    await job(ct).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (ct.IsCancellationRequested)
                {
                    break;
                }
                catch (Exception ex)
                {
                    var cfg = LoadSettings();
                    NodeRuntimeState.AddNetworkLog("TELEGRAM", "BOT", "/send", 0, SanitizeTokenForLog(ex.Message, cfg.BotToken));
                }
            }
        }
        catch (OperationCanceledException) when (ct.IsCancellationRequested)
        {
        }
    }

    private void HandlePacketReceived(SolicitudEntrante sol)
    {
        if (sol == null || sol.Id <= 0 || !string.Equals(sol.Estado, "Pendiente", StringComparison.OrdinalIgnoreCase))
            return;

        var settings = LoadSettings();
        if (!settings.Enabled || string.IsNullOrWhiteSpace(settings.BotToken) || !settings.AuthorizedChatId.HasValue)
            return;

        long chatId = settings.AuthorizedChatId.Value;
        string sigText = sol.FirmaX509Valida ? "Válida ✓" : "No verificada / Inválida";
        string text =
            $"🔐 Nueva solicitud entrante #{sol.Id}\n" +
            $"Origen: {sol.NodoOrigen} ({sol.IpOrigen})\n" +
            $"Algoritmo: {sol.AlgoritmoCodigo}\n" +
            $"Archivo: {sol.NombreZip}\n" +
            $"Firma X.509: {sigText}\n" +
            $"Fecha: {sol.FechaRecepcion:dd/MM/yyyy HH:mm:ss}";

        object replyMarkup = new
        {
            inline_keyboard = new[]
            {
                new[]
                {
                    new { text = "✅ Aceptar y Descifrar", callback_data = $"accept:{sol.Id}" },
                    new { text = "❌ Rechazar", callback_data = $"reject:{sol.Id}" }
                }
            }
        };

        EnqueueSend(async token =>
        {
            var latest = LoadSettings();
            if (!latest.Enabled || string.IsNullOrWhiteSpace(latest.BotToken) || !latest.AuthorizedChatId.HasValue)
                return;

            await SendMessageDirectAsync(latest.BotToken, chatId, text, replyMarkup, token).ConfigureAwait(false);
        });
    }

    private void HandlePacketDecrypted(DecryptedPacketOutcome outcome)
    {
        if (outcome == null) return;

        var settings = LoadSettings();
        if (!settings.Enabled || string.IsNullOrWhiteSpace(settings.BotToken) || !settings.AuthorizedChatId.HasValue)
            return;

        long chatId = settings.AuthorizedChatId.Value;
        byte[] bytesCopy = outcome.PlainBytes.ToArray();
        string safeFileName = SanitizeFileName(outcome.FileName, outcome.Extension);
        bool sendContent = settings.SendDecryptedContent;

        string summary =
            $"✅ Descifrado completado ({outcome.TriggeredBy})\n" +
            $"Origen: {outcome.SourceNode} | Algoritmo: {outcome.AlgorithmCode}\n" +
            $"Archivo: {safeFileName} ({FormatByteSize(bytesCopy.LongLength)})" +
            (string.IsNullOrWhiteSpace(outcome.VerificationSummary)
                ? string.Empty
                : $"\nIntegridad: {outcome.VerificationSummary}");

        EnqueueSend(async token =>
        {
            var latest = LoadSettings();
            if (!latest.Enabled || string.IsNullOrWhiteSpace(latest.BotToken) || !latest.AuthorizedChatId.HasValue)
                return;

            if (!sendContent || !latest.SendDecryptedContent)
            {
                await SendMessageDirectAsync(
                    latest.BotToken,
                    chatId,
                    summary + "\n🔒 Envío de contenido desactivado en Ajustes de ModuloCrypto.",
                    null,
                    token).ConfigureAwait(false);
                return;
            }

            if (TryDecodeDisplayableText(bytesCopy, outcome.Extension, safeFileName, out string plainText))
            {
                string fullMsg = summary + "\n\n📄 Contenido descifrado:\n" + plainText;
                await SendMessageDirectAsync(latest.BotToken, chatId, fullMsg, null, token).ConfigureAwait(false);
                return;
            }

            if (bytesCopy.LongLength <= MaxTelegramDocumentBytes)
            {
                string caption = summary.Length > 950 ? summary[..950] + "…" : summary;
                await SendDocumentDirectAsync(latest.BotToken, chatId, safeFileName, bytesCopy, caption, token).ConfigureAwait(false);
                return;
            }

            await SendMessageDirectAsync(
                latest.BotToken,
                chatId,
                summary + "\n📦 El archivo descifrado supera 49 MB (límite Telegram Bot API). Consúltalo localmente en ModuloCrypto.",
                null,
                token).ConfigureAwait(false);
        });
    }

    private async Task RunPollingLoopAsync(CancellationToken ct)
    {
        int backoffIndex = 0;

        while (!ct.IsCancellationRequested)
        {
            var settings = LoadSettings();
            if (!settings.Enabled || string.IsNullOrWhiteSpace(settings.BotToken))
            {
                SetStatus(TelegramRuntimeStatus.Desactivado, "Desactivado");
                return;
            }

            string token = settings.BotToken;
            try
            {
                using var reqCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
                reqCts.CancelAfter(TimeSpan.FromSeconds(LongPollSeconds + 7));

                long offset = Interlocked.Read(ref _lastUpdateOffset);
                string url =
                    $"https://api.telegram.org/bot{token}/getUpdates" +
                    $"?offset={offset}&timeout={LongPollSeconds}&allowed_updates=%5B%22message%22%2C%22callback_query%22%5D";

                using var resp = await _pollClient.GetAsync(url, reqCts.Token).ConfigureAwait(false);
                string body = await resp.Content.ReadAsStringAsync(reqCts.Token).ConfigureAwait(false);

                if (!resp.IsSuccessStatusCode)
                {
                    if (resp.StatusCode == HttpStatusCode.Unauthorized)
                        SetStatus(TelegramRuntimeStatus.ErrorRed, "Token inválido (HTTP 401)");
                    else
                        SetStatus(TelegramRuntimeStatus.ErrorRed, $"Error Telegram HTTP {(int)resp.StatusCode}");

                    await DelayBackoffAsync(ref backoffIndex, ct).ConfigureAwait(false);
                    continue;
                }

                using var doc = JsonDocument.Parse(body);
                if (!doc.RootElement.TryGetProperty("ok", out var okEl) || !okEl.GetBoolean())
                {
                    SetStatus(TelegramRuntimeStatus.ErrorRed, "Telegram devolvió ok=false");
                    await DelayBackoffAsync(ref backoffIndex, ct).ConfigureAwait(false);
                    continue;
                }

                backoffIndex = 0;
                var latestAfterPoll = LoadSettings();
                string linkLabel = latestAfterPoll.AuthorizedChatId.HasValue
                    ? $"Escuchando (Chat {latestAfterPoll.AuthorizedChatId.Value})"
                    : "Escuchando (sin vincular)";
                if (Status != TelegramRuntimeStatus.Escuchando || StatusText != linkLabel)
                    SetStatus(TelegramRuntimeStatus.Escuchando, linkLabel);

                if (doc.RootElement.TryGetProperty("result", out var resultsEl) &&
                    resultsEl.ValueKind == JsonValueKind.Array)
                {
                    foreach (var update in resultsEl.EnumerateArray())
                    {
                        if (update.TryGetProperty("update_id", out var uidEl) && uidEl.TryGetInt64(out long updateId))
                        {
                            long next = updateId + 1;
                            if (next > Interlocked.Read(ref _lastUpdateOffset))
                                Interlocked.Exchange(ref _lastUpdateOffset, next);
                        }

                        await ProcessUpdateElementAsync(update, ct).ConfigureAwait(false);
                    }
                }
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                break;
            }
            catch (HttpRequestException ex)
            {
                SetStatus(TelegramRuntimeStatus.SinInternet, "Sin Internet / api.telegram.org inaccesible");
                NodeRuntimeState.AddNetworkLog("TELEGRAM", "BOT", "/getUpdates", 0, SanitizeTokenForLog(ex.Message, token));
                await DelayBackoffAsync(ref backoffIndex, ct).ConfigureAwait(false);
            }
            catch (TaskCanceledException)
            {
                if (ct.IsCancellationRequested) break;
                SetStatus(TelegramRuntimeStatus.SinInternet, "Timeout de red con api.telegram.org");
                await DelayBackoffAsync(ref backoffIndex, ct).ConfigureAwait(false);
            }
            catch (Exception ex)
            {
                SetStatus(TelegramRuntimeStatus.ErrorRed, "Error de protocolo Telegram");
                NodeRuntimeState.AddNetworkLog("TELEGRAM", "BOT", "/getUpdates", 0, SanitizeTokenForLog(ex.Message, token));
                await DelayBackoffAsync(ref backoffIndex, ct).ConfigureAwait(false);
            }
        }
    }

    private static Task DelayBackoffAsync(ref int backoffIndex, CancellationToken ct)
    {
        int sec = BackoffSeconds[Math.Clamp(backoffIndex, 0, BackoffSeconds.Length - 1)];
        if (backoffIndex < BackoffSeconds.Length - 1)
            backoffIndex++;
        return Task.Delay(TimeSpan.FromSeconds(sec), ct);
    }

    internal async Task<bool> ProcessUpdateElementAsync(JsonElement update, CancellationToken ct = default)
    {
        try
        {
            if (update.TryGetProperty("callback_query", out var cbEl) && cbEl.ValueKind == JsonValueKind.Object)
            {
                await HandleCallbackQueryAsync(cbEl, ct).ConfigureAwait(false);
                return true;
            }

            if (update.TryGetProperty("message", out var msgEl) && msgEl.ValueKind == JsonValueKind.Object)
            {
                await HandleIncomingMessageAsync(msgEl, ct).ConfigureAwait(false);
                return true;
            }

            return false;
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            var cfg = LoadSettings();
            NodeRuntimeState.AddNetworkLog("TELEGRAM", "BOT", "/update", 0, SanitizeTokenForLog(ex.Message, cfg.BotToken));
            return false;
        }
    }

    private async Task HandleIncomingMessageAsync(JsonElement msg, CancellationToken ct)
    {
        if (!msg.TryGetProperty("chat", out var chatEl) ||
            !chatEl.TryGetProperty("id", out var chatIdEl) ||
            !chatIdEl.TryGetInt64(out long chatId))
        {
            return;
        }

        int messageId = msg.TryGetProperty("message_id", out var midEl) && midEl.TryGetInt32(out int mId) ? mId : 0;
        string? username = ExtractSenderUsername(msg, chatEl);
        string text = msg.TryGetProperty("text", out var textEl) && textEl.ValueKind == JsonValueKind.String
            ? (textEl.GetString() ?? string.Empty).Trim()
            : string.Empty;

        if (string.IsNullOrWhiteSpace(text))
            return;

        var settings = LoadSettings();
        if (string.IsNullOrWhiteSpace(settings.BotToken))
            return;

        string normalizedCmd = ExtractCommandToken(text, out string cmdArg);

        // Emparejamiento de un solo uso (/vincular <CODE> o /start <CODE>)
        if (normalizedCmd is "/vincular" or "/start" && !string.IsNullOrWhiteSpace(cmdArg))
        {
            if (!TryConsumePairingCode(cmdArg))
            {
                // Descartar silenciosamente intentos inválidos/expirados para no revelar información
                return;
            }

            settings.AuthorizedChatId = chatId;
            settings.AuthorizedUsername = username;
            SaveSettings(settings);

            if (Status == TelegramRuntimeStatus.Escuchando)
                SetStatus(TelegramRuntimeStatus.Escuchando, $"Escuchando (Chat {chatId})");

            await SendMessageDirectAsync(
                settings.BotToken,
                chatId,
                $"✅ Celular vinculado con ModuloCrypto ({NodeRuntimeState.CurrentNodeId}).\n" +
                $"Comandos disponibles: /estado, /pendientes, /cancelar, /desactivar",
                null,
                ct).ConfigureAwait(false);
            return;
        }

        // Lista blanca estricta: descartar silenciosamente cualquier mensaje no autorizado
        if (!settings.AuthorizedChatId.HasValue || chatId != settings.AuthorizedChatId.Value)
            return;

        if (normalizedCmd.StartsWith('/'))
        {
            switch (normalizedCmd)
            {
                case "/estado":
                    await SendStatusSummaryAsync(settings, chatId, ct).ConfigureAwait(false);
                    return;

                case "/pendientes":
                    await SendPendingRequestsAsync(settings, chatId, ct).ConfigureAwait(false);
                    return;

                case "/cancelar":
                    PendingKeyCapture? cancelled;
                    lock (_pendingKeyLock)
                    {
                        cancelled = _pendingKeyRequest;
                        _pendingKeyRequest = null;
                    }
                    await SendMessageDirectAsync(
                        settings.BotToken,
                        chatId,
                        cancelled == null
                            ? "No había ingreso de llave pendiente."
                            : $"❌ Ingreso de llave cancelado para solicitud #{cancelled.SolicitudId}.",
                        null,
                        ct).ConfigureAwait(false);
                    return;

                case "/desactivar":
                    await SendMessageDirectAsync(
                        settings.BotToken,
                        chatId,
                        "⏸ Desactivando puente Telegram de ModuloCrypto...",
                        null,
                        ct).ConfigureAwait(false);

                    settings.Enabled = false;
                    SaveSettings(settings);
                    _ = Task.Run(() => StopAsync(), CancellationToken.None);
                    return;

                case "/start":
                case "/ayuda":
                case "/help":
                    await SendMessageDirectAsync(
                        settings.BotToken,
                        chatId,
                        $"🤖 Control Remoto ModuloCrypto ({NodeRuntimeState.CurrentNodeId})\n" +
                        $"• /estado — Estado del nodo, protocolo, IP y cola\n" +
                        $"• /pendientes — Solicitudes pendientes con botones\n" +
                        $"• /cancelar — Cancela captura pendiente de llave\n" +
                        $"• /desactivar — Desactiva el bot remotamente",
                        null,
                        ct).ConfigureAwait(false);
                    return;

                default:
                    await SendMessageDirectAsync(
                        settings.BotToken,
                        chatId,
                        "Comando no reconocido. Usa /estado, /pendientes, /cancelar o /desactivar.",
                        null,
                        ct).ConfigureAwait(false);
                    return;
            }
        }

        // Texto plano: verificar si hay solicitud esperando llave manual
        PendingKeyCapture? pending;
        lock (_pendingKeyLock)
        {
            pending = _pendingKeyRequest;
            if (pending != null && DateTime.UtcNow > pending.ExpiresAtUtc)
            {
                _pendingKeyRequest = null;
                pending = null;
            }
            else if (pending != null)
            {
                _pendingKeyRequest = null;
            }
        }

        if (pending == null)
            return;

        if (messageId > 0)
            await TryDeleteMessageAsync(settings.BotToken, chatId, messageId, ct).ConfigureAwait(false);

        var result = await PacketWorkflowService.AcceptAndDecryptSolicitudAsync(
            pending.SolicitudId,
            manualSecretInput: text,
            allowRemoteInverse: true,
            triggeredBy: "Telegram",
            customDbPath: _customDbPath,
            ct: ct).ConfigureAwait(false);

        if (result.Status != AcceptWorkflowStatus.Decrypted)
        {
            await SendMessageDirectAsync(
                settings.BotToken,
                chatId,
                $"⚠️ No se pudo descifrar la solicitud #{pending.SolicitudId}: {result.Message}\n" +
                $"Vuelve a pulsar '✅ Aceptar y Descifrar' desde /pendientes si deseas reintentar.",
                null,
                ct).ConfigureAwait(false);
        }
    }

    private async Task HandleCallbackQueryAsync(JsonElement cb, CancellationToken ct)
    {
        string callbackId = cb.TryGetProperty("id", out var idEl) ? (idEl.GetString() ?? string.Empty) : string.Empty;
        string data = cb.TryGetProperty("data", out var dataEl) ? (dataEl.GetString() ?? string.Empty) : string.Empty;

        if (!cb.TryGetProperty("message", out var msgEl) ||
            !msgEl.TryGetProperty("chat", out var chatEl) ||
            !chatEl.TryGetProperty("id", out var chatIdEl) ||
            !chatIdEl.TryGetInt64(out long chatId))
        {
            return;
        }

        int messageId = msgEl.TryGetProperty("message_id", out var midEl) && midEl.TryGetInt32(out int mId) ? mId : 0;

        var settings = LoadSettings();
        if (string.IsNullOrWhiteSpace(settings.BotToken) ||
            !settings.AuthorizedChatId.HasValue ||
            chatId != settings.AuthorizedChatId.Value)
        {
            // Usuario no autorizado: descarte silencioso
            return;
        }

        if (string.IsNullOrWhiteSpace(data))
            return;

        if (data.StartsWith("reject:", StringComparison.OrdinalIgnoreCase) &&
            int.TryParse(data.AsSpan("reject:".Length), NumberStyles.Integer, CultureInfo.InvariantCulture, out int rejectId))
        {
            await AnswerCallbackQueryAsync(settings.BotToken, callbackId, "Rechazando solicitud...", ct).ConfigureAwait(false);
            if (messageId > 0)
                await ClearInlineButtonsAsync(settings.BotToken, chatId, messageId, ct).ConfigureAwait(false);

            bool ok = await PacketWorkflowService.RejectSolicitudAsync(rejectId, "Telegram", _customDbPath, ct).ConfigureAwait(false);
            await SendMessageDirectAsync(
                settings.BotToken,
                chatId,
                ok ? $"❌ Solicitud #{rejectId} rechazada desde Telegram." : $"⚠️ Solicitud #{rejectId} no encontrada.",
                null,
                ct).ConfigureAwait(false);
            return;
        }

        if (data.StartsWith("accept:", StringComparison.OrdinalIgnoreCase) &&
            int.TryParse(data.AsSpan("accept:".Length), NumberStyles.Integer, CultureInfo.InvariantCulture, out int acceptId))
        {
            await AnswerCallbackQueryAsync(settings.BotToken, callbackId, "Procesando solicitud...", ct).ConfigureAwait(false);
            if (messageId > 0)
                await ClearInlineButtonsAsync(settings.BotToken, chatId, messageId, ct).ConfigureAwait(false);

            var result = await PacketWorkflowService.AcceptAndDecryptSolicitudAsync(
                acceptId,
                manualSecretInput: null,
                allowRemoteInverse: true,
                triggeredBy: "Telegram",
                customDbPath: _customDbPath,
                ct: ct).ConfigureAwait(false);

            switch (result.Status)
            {
                case AcceptWorkflowStatus.Decrypted:
                    // HandlePacketDecrypted envía automáticamente el resultado / archivo al chat autorizado.
                    break;

                case AcceptWorkflowStatus.NeedsSecretKey:
                    lock (_pendingKeyLock)
                    {
                        _pendingKeyRequest = new PendingKeyCapture(
                            acceptId,
                            result.AlgorithmCode,
                            result.PromptSpec?.PrimaryFieldName ?? "key",
                            DateTime.UtcNow.AddMinutes(3),
                            result.PromptSpec);
                    }

                    string formatHint = result.PromptSpec?.ExpectedFormatHint ?? "llave en Base64, UTF-8 o decimal";
                    await SendMessageDirectAsync(
                        settings.BotToken,
                        chatId,
                        $"🔑 La solicitud #{acceptId} ({result.AlgorithmCode} de {result.SourceNode}) requiere llave manual.\n" +
                        $"Responde enviando la llave ({formatHint}).\n" +
                        $"Tu mensaje con la llave se eliminará automáticamente del chat al recibirse.\n" +
                        $"Usa /cancelar para abortar (expira en 3 minutos).",
                        null,
                        ct).ConfigureAwait(false);
                    break;

                case AcceptWorkflowStatus.MissingZip:
                    await SendMessageDirectAsync(
                        settings.BotToken,
                        chatId,
                        $"⚠️ Solicitud #{acceptId}: no se encontró el archivo .ZIP temporal en disco.",
                        null,
                        ct).ConfigureAwait(false);
                    break;

                default:
                    await SendMessageDirectAsync(
                        settings.BotToken,
                        chatId,
                        $"❌ Error en solicitud #{acceptId}: {result.Message}",
                        null,
                        ct).ConfigureAwait(false);
                    break;
            }
        }
    }

    private async Task SendStatusSummaryAsync(TelegramBotSettings settings, long chatId, CancellationToken ct)
    {
        int pendingCount = 0;
        try
        {
            using var db = OpenDb();
            pendingCount = await db.SolicitudesEntrantes
                .AsNoTracking()
                .CountAsync(s => s.Estado == "Pendiente", ct)
                .ConfigureAwait(false);
        }
        catch { }

        int onlinePeers = NodeRuntimeState.NetworkPeers.Count(p =>
            string.Equals(p.Status, "online", StringComparison.OrdinalIgnoreCase));

        string msg =
            $"📡 Estado de ModuloCrypto\n" +
            $"Nodo local: {NodeRuntimeState.CurrentNodeId} (v{NodeRuntimeState.ProtocolVersion})\n" +
            $"IP / Puerto: {NodeRuntimeState.LocalIpAddress}:{NodeRuntimeState.ApiPort}\n" +
            $"Nodos online: {onlinePeers}/{NodeRuntimeState.NetworkPeers.Count}\n" +
            $"Solicitudes pendientes: {pendingCount}\n" +
            $"Puente Telegram: {StatusText}";

        await SendMessageDirectAsync(settings.BotToken, chatId, msg, null, ct).ConfigureAwait(false);
    }

    private async Task SendPendingRequestsAsync(TelegramBotSettings settings, long chatId, CancellationToken ct)
    {
        List<SolicitudEntrante> pending;
        try
        {
            using var db = OpenDb();
            pending = await db.SolicitudesEntrantes
                .AsNoTracking()
                .Where(s => s.Estado == "Pendiente")
                .OrderByDescending(s => s.Id)
                .Take(10)
                .ToListAsync(ct)
                .ConfigureAwait(false);
        }
        catch
        {
            await SendMessageDirectAsync(settings.BotToken, chatId, "⚠️ Error al consultar la base de datos SQLite.", null, ct)
                .ConfigureAwait(false);
            return;
        }

        if (pending.Count == 0)
        {
            await SendMessageDirectAsync(settings.BotToken, chatId, "📭 No hay solicitudes pendientes.", null, ct)
                .ConfigureAwait(false);
            return;
        }

        int shown = Math.Min(pending.Count, 5);
        await SendMessageDirectAsync(
            settings.BotToken,
            chatId,
            $"📬 Hay {pending.Count} solicitud(es) pendiente(s). Mostrando las {shown} más recientes:",
            null,
            ct).ConfigureAwait(false);

        for (int i = 0; i < shown; i++)
        {
            var sol = pending[i];
            string card =
                $"🔐 Solicitud #{sol.Id}\n" +
                $"Origen: {sol.NodoOrigen} ({sol.IpOrigen})\n" +
                $"Algoritmo: {sol.AlgoritmoCodigo} | Archivo: {sol.NombreZip}\n" +
                $"Fecha: {sol.FechaRecepcion:dd/MM/yyyy HH:mm}";

            object replyMarkup = new
            {
                inline_keyboard = new[]
                {
                    new[]
                    {
                        new { text = "✅ Aceptar y Descifrar", callback_data = $"accept:{sol.Id}" },
                        new { text = "❌ Rechazar", callback_data = $"reject:{sol.Id}" }
                    }
                }
            };

            await SendMessageDirectAsync(settings.BotToken, chatId, card, replyMarkup, ct).ConfigureAwait(false);
        }
    }

    private async Task<bool> SendMessageDirectAsync(
        string token,
        long chatId,
        string text,
        object? replyMarkup,
        CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(token)) return false;

        string clippedText = text.Length > 4000 ? text[..3997] + "…" : text;
        object payload = replyMarkup == null
            ? new { chat_id = chatId, text = clippedText }
            : new { chat_id = chatId, text = clippedText, reply_markup = replyMarkup };

        try
        {
            using var reqCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            reqCts.CancelAfter(TimeSpan.FromSeconds(15));

            string url = $"https://api.telegram.org/bot{token}/sendMessage";
            using var content = new StringContent(JsonSerializer.Serialize(payload), Encoding.UTF8, "application/json");
            using var resp = await _sendClient.PostAsync(url, content, reqCts.Token).ConfigureAwait(false);
            return resp.IsSuccessStatusCode;
        }
        catch
        {
            return false;
        }
    }

    private async Task<bool> SendDocumentDirectAsync(
        string token,
        long chatId,
        string fileName,
        byte[] fileBytes,
        string? caption,
        CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(token)) return false;

        try
        {
            using var reqCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            reqCts.CancelAfter(TimeSpan.FromSeconds(25));

            using var form = new MultipartFormDataContent();
            form.Add(new StringContent(chatId.ToString(CultureInfo.InvariantCulture)), "chat_id");
            if (!string.IsNullOrWhiteSpace(caption))
                form.Add(new StringContent(caption), "caption");

            var fileContent = new ByteArrayContent(fileBytes);
            fileContent.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");
            form.Add(fileContent, "document", fileName);

            string url = $"https://api.telegram.org/bot{token}/sendDocument";
            using var resp = await _sendClient.PostAsync(url, form, reqCts.Token).ConfigureAwait(false);
            return resp.IsSuccessStatusCode;
        }
        catch
        {
            return false;
        }
    }

    private async Task AnswerCallbackQueryAsync(string token, string callbackQueryId, string text, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(token) || string.IsNullOrWhiteSpace(callbackQueryId))
            return;

        try
        {
            using var reqCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            reqCts.CancelAfter(TimeSpan.FromSeconds(8));

            string url = $"https://api.telegram.org/bot{token}/answerCallbackQuery";
            using var content = new StringContent(
                JsonSerializer.Serialize(new { callback_query_id = callbackQueryId, text }),
                Encoding.UTF8,
                "application/json");
            using var _ = await _sendClient.PostAsync(url, content, reqCts.Token).ConfigureAwait(false);
        }
        catch { }
    }

    private async Task ClearInlineButtonsAsync(string token, long chatId, int messageId, CancellationToken ct)
    {
        try
        {
            using var reqCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            reqCts.CancelAfter(TimeSpan.FromSeconds(8));

            string url = $"https://api.telegram.org/bot{token}/editMessageReplyMarkup";
            var payload = new
            {
                chat_id = chatId,
                message_id = messageId,
                reply_markup = new { inline_keyboard = Array.Empty<object>() }
            };
            using var content = new StringContent(JsonSerializer.Serialize(payload), Encoding.UTF8, "application/json");
            using var _ = await _sendClient.PostAsync(url, content, reqCts.Token).ConfigureAwait(false);
        }
        catch { }
    }

    private async Task TryDeleteMessageAsync(string token, long chatId, int messageId, CancellationToken ct)
    {
        try
        {
            using var reqCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            reqCts.CancelAfter(TimeSpan.FromSeconds(8));

            string url = $"https://api.telegram.org/bot{token}/deleteMessage";
            using var content = new StringContent(
                JsonSerializer.Serialize(new { chat_id = chatId, message_id = messageId }),
                Encoding.UTF8,
                "application/json");
            using var _ = await _sendClient.PostAsync(url, content, reqCts.Token).ConfigureAwait(false);
        }
        catch { }
    }

    private static string? ExtractSenderUsername(JsonElement msg, JsonElement chat)
    {
        if (msg.TryGetProperty("from", out var fromEl) &&
            fromEl.TryGetProperty("username", out var fromUser) &&
            fromUser.ValueKind == JsonValueKind.String)
        {
            string? u = fromUser.GetString();
            if (!string.IsNullOrWhiteSpace(u))
                return "@" + u.TrimStart('@');
        }

        if (chat.TryGetProperty("username", out var chatUser) &&
            chatUser.ValueKind == JsonValueKind.String)
        {
            string? u = chatUser.GetString();
            if (!string.IsNullOrWhiteSpace(u))
                return "@" + u.TrimStart('@');
        }

        return null;
    }

    private static string ExtractCommandToken(string rawText, out string argument)
    {
        argument = string.Empty;
        string trimmed = rawText.Trim();
        if (!trimmed.StartsWith('/'))
            return string.Empty;

        int spaceIdx = trimmed.IndexOfAny([' ', '\t', '\r', '\n']);
        string cmdPart = spaceIdx < 0 ? trimmed : trimmed[..spaceIdx];
        if (spaceIdx >= 0)
            argument = trimmed[(spaceIdx + 1)..].Trim();

        int atIdx = cmdPart.IndexOf('@');
        if (atIdx > 0)
            cmdPart = cmdPart[..atIdx];

        return cmdPart.ToLowerInvariant();
    }

    private static bool TryDecodeDisplayableText(byte[] bytes, string extension, string fileName, out string text)
    {
        text = string.Empty;
        string ext = !string.IsNullOrWhiteSpace(extension) ? extension : Path.GetExtension(fileName);
        if (!string.IsNullOrWhiteSpace(ext) && BinaryExtensions.Contains(ext))
            return false;

        if (bytes.Length == 0)
        {
            text = "(vacío)";
            return true;
        }

        if (bytes.Length > 16384 || Array.IndexOf(bytes, (byte)0) >= 0)
            return false;

        try
        {
            var utf8Strict = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);
            string decoded = utf8Strict.GetString(bytes);
            if (decoded.Length > MaxTelegramTextLength)
                return false;

            int controlCount = 0;
            foreach (char ch in decoded)
            {
                if (char.IsControl(ch) && ch is not '\r' and not '\n' and not '\t')
                    controlCount++;
            }

            if (decoded.Length > 0 && (double)controlCount / decoded.Length > 0.05)
                return false;

            text = decoded;
            return true;
        }
        catch
        {
            return false;
        }
    }

    private static string SanitizeFileName(string fileName, string extension)
    {
        string raw = string.IsNullOrWhiteSpace(fileName) ? "archivo" : Path.GetFileName(fileName.Trim());
        foreach (char invalid in Path.GetInvalidFileNameChars())
            raw = raw.Replace(invalid, '_');

        if (!string.IsNullOrWhiteSpace(extension) && !raw.EndsWith(extension, StringComparison.OrdinalIgnoreCase))
        {
            string ext = extension.StartsWith('.') ? extension : "." + extension;
            if (!Path.HasExtension(raw))
                raw += ext;
        }

        return string.IsNullOrWhiteSpace(raw) ? "archivo.bin" : raw;
    }

    private static string FormatByteSize(long byteCount)
    {
        if (byteCount < 1024) return $"{byteCount} B";
        if (byteCount < 1024 * 1024) return $"{byteCount / 1024.0:F1} KB";
        return $"{byteCount / (1024.0 * 1024.0):F2} MB";
    }

    private static string SanitizeTokenForLog(string message, string? token)
    {
        if (string.IsNullOrWhiteSpace(message)) return "Error desconocido";
        return !string.IsNullOrWhiteSpace(token)
            ? message.Replace(token, "[TOKEN]", StringComparison.Ordinal)
            : message;
    }

    public void Dispose()
    {
        if (_disposed) return;
        _disposed = true;

        try { StopLockedAsync().GetAwaiter().GetResult(); } catch { }
        try { _pollClient.Dispose(); } catch { }
        try { _sendClient.Dispose(); } catch { }
        if (_ownsHandler)
        {
            try { _httpHandler.Dispose(); } catch { }
        }
        try { _lifecycleLock.Dispose(); } catch { }
    }
}
