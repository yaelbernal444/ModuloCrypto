using ModuloCrypto.Core.Data;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace ModuloCrypto.Core.Services;

/// <summary>
/// Configuración persistente del puente con Telegram Bot (almacenada exclusivamente cifrada mediante Windows DPAPI).
/// </summary>
public sealed class TelegramBotSettings
{
    public string BotToken { get; set; } = string.Empty;
    public long? AuthorizedChatId { get; set; }
    public string? AuthorizedUsername { get; set; }
    public bool Enabled { get; set; }
    public bool SendDecryptedContent { get; set; } = true;
}

/// <summary>
/// Almacén seguro de credenciales y estado del Bot Telegram protegido con ProtectedData (CurrentUser).
/// Nunca escribe tokens ni secretos en texto claro en disco o repositorio.
/// </summary>
public static class TelegramConfigStore
{
    private static readonly byte[] DpapiEntropy = Encoding.UTF8.GetBytes("ModuloCrypto.TelegramBot.DPAPI.v1");
    private static readonly object SyncLock = new();

    private static readonly JsonSerializerOptions JsonOpts = new()
    {
        WriteIndented = false,
        PropertyNameCaseInsensitive = true
    };

    public static string DefaultFilePath => Path.Combine(AppDbContext.AppDataDirectory, "telegram_bot.dat");

    public static event Action<TelegramBotSettings>? OnSettingsChanged;

    public static TelegramBotSettings Load(string? customFilePath = null)
    {
        string path = string.IsNullOrWhiteSpace(customFilePath) ? DefaultFilePath : customFilePath;
        lock (SyncLock)
        {
            if (!File.Exists(path))
                return new TelegramBotSettings();

            byte[]? plainBytes = null;
            try
            {
                byte[] protectedBytes = File.ReadAllBytes(path);
                if (protectedBytes.Length == 0)
                    return new TelegramBotSettings();

                plainBytes = ProtectedData.Unprotect(protectedBytes, DpapiEntropy, DataProtectionScope.CurrentUser);
                var parsed = JsonSerializer.Deserialize<TelegramBotSettings>(plainBytes, JsonOpts);
                return parsed ?? new TelegramBotSettings();
            }
            catch
            {
                return new TelegramBotSettings();
            }
            finally
            {
                if (plainBytes != null)
                    CryptographicOperations.ZeroMemory(plainBytes);
            }
        }
    }

    public static void Save(TelegramBotSettings settings, string? customFilePath = null)
    {
        ArgumentNullException.ThrowIfNull(settings);
        string path = string.IsNullOrWhiteSpace(customFilePath) ? DefaultFilePath : customFilePath;

        var copyToPersist = new TelegramBotSettings
        {
            BotToken = (settings.BotToken ?? string.Empty).Trim(),
            AuthorizedChatId = settings.AuthorizedChatId,
            AuthorizedUsername = string.IsNullOrWhiteSpace(settings.AuthorizedUsername)
                ? null
                : settings.AuthorizedUsername.Trim(),
            Enabled = settings.Enabled,
            SendDecryptedContent = settings.SendDecryptedContent
        };

        byte[]? plainBytes = null;
        lock (SyncLock)
        {
            try
            {
                string? dir = Path.GetDirectoryName(path);
                if (!string.IsNullOrWhiteSpace(dir))
                    Directory.CreateDirectory(dir);

                plainBytes = JsonSerializer.SerializeToUtf8Bytes(copyToPersist, JsonOpts);
                byte[] protectedBytes = ProtectedData.Protect(plainBytes, DpapiEntropy, DataProtectionScope.CurrentUser);
                File.WriteAllBytes(path, protectedBytes);
            }
            finally
            {
                if (plainBytes != null)
                    CryptographicOperations.ZeroMemory(plainBytes);
            }
        }

        if (string.IsNullOrWhiteSpace(customFilePath))
            OnSettingsChanged?.Invoke(copyToPersist);
    }
}
