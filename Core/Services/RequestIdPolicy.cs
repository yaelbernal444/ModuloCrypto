using ModuloCrypto.Core.Data;

namespace ModuloCrypto.Core.Services;

/// <summary>
/// Candado de requestId (igual que el del EQ06):
///  • Encendido 🔒 → los paquetes que manda este nodo llevan requestId en manifest.json y los paquetes
///    que llegan SIN requestId se rechazan con 400 E-MANIFEST.
///  • Apagado 🔓 → comportamiento de siempre: requestId opcional al mandar y al recibir.
/// Se guarda en requestid-obligatorio.txt dentro de la carpeta de datos del nodo. Por omisión está apagado.
/// </summary>
public static class RequestIdPolicy
{
    private static readonly object SyncLock = new();
    private static bool? _enabled;

    public static event Action<bool>? OnChanged;

    public static string FilePath => Path.Combine(AppDbContext.AppDataDirectory, "requestid-obligatorio.txt");

    public static bool Enabled
    {
        get
        {
            lock (SyncLock)
            {
                if (_enabled == null)
                {
                    try
                    {
                        _enabled = File.Exists(FilePath) &&
                                   string.Equals(File.ReadAllText(FilePath).Trim(), "true", StringComparison.OrdinalIgnoreCase);
                    }
                    catch
                    {
                        _enabled = false;
                    }
                }
                return _enabled.Value;
            }
        }
        set
        {
            lock (SyncLock)
            {
                _enabled = value;
                try { File.WriteAllText(FilePath, value ? "true" : "false"); } catch { }
            }
            OnChanged?.Invoke(value);
        }
    }

    /// <summary>requestId para un paquete de salida: el que ya traía, o uno nuevo si el candado está encendido.</summary>
    public static string? ForOutgoing(string? requestId)
    {
        if (!string.IsNullOrWhiteSpace(requestId))
            return requestId;
        return Enabled ? Guid.NewGuid().ToString("D").ToLowerInvariant() : null;
    }
}
