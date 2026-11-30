namespace ModuloCrypto.Security;

public sealed class CryptoAlgorithmInfo
{
    public int AlgorithmId { get; set; } = 1;
    public string Code { get; init; } = string.Empty;
    public string DisplayName { get; init; } = string.Empty;
    public string Category { get; init; } = string.Empty;
    public string Description { get; init; } = string.Empty;
    public string OwnerNode { get; set; } = "EQ01";
    public bool IsReversible { get; init; } = true;

    public override string ToString() => $"{Code} — {DisplayName}";
}

/// <summary>
/// Contexto explícito de ejecución criptográfica (cifrado y descifrado) para transportar PacketId, RequestId,
/// OriginalFileName, OriginalExtension y KeyId sin inyectar ni contaminar jamás publicParameters del manifiesto.
/// </summary>
public sealed record CryptoExecutionContext(
    string? PacketId = null,
    string? RequestId = null,
    string? OriginalFileName = null,
    string? OriginalExtension = null,
    string? KeyId = null);

/// <summary>
/// Alias retrocompatible con llamadas existentes que construyen DecryptionContext.
/// </summary>
public sealed record DecryptionContext(
    string? PacketId = null,
    string? RequestId = null,
    string? OriginalFileName = null,
    string? OriginalExtension = null,
    string? KeyId = null)
{
    public CryptoExecutionContext ToExecutionContext() =>
        new(PacketId, RequestId, OriginalFileName, OriginalExtension, KeyId);

    public static implicit operator CryptoExecutionContext?(DecryptionContext? ctx) =>
        ctx?.ToExecutionContext();
}

public sealed class CryptoOperationResult
{
    public bool Success { get; init; } = true;
    public string AlgorithmCode { get; init; } = string.Empty;
    public byte[] OutputBytes { get; init; } = Array.Empty<byte>();
    public string SecretKeyBase64 { get; init; } = string.Empty;
    public string PublicParametersJson { get; init; } = "{}";
    public string OutputExtensionOverride { get; init; } = string.Empty;
    public string Summary { get; init; } = string.Empty;
}

public interface ICryptoStrategy
{
    CryptoAlgorithmInfo Info { get; }

    CryptoOperationResult Encrypt(byte[] plainBytes, string? optionalPassphrase = null);

    CryptoOperationResult Encrypt(byte[] plainBytes, string? optionalPassphrase, CryptoExecutionContext? context)
        => Encrypt(plainBytes, optionalPassphrase);

    CryptoOperationResult Encrypt(byte[] plainBytes, string? optionalPassphrase, string? packetId)
        => Encrypt(plainBytes, optionalPassphrase, new CryptoExecutionContext(PacketId: packetId));

    CryptoOperationResult Decrypt(byte[] cipherBytes, string secretKeyBase64, string publicParametersJson);

    CryptoOperationResult Decrypt(
        byte[] cipherBytes,
        string secretKeyOrPassphrase,
        string publicParametersJson,
        CryptoExecutionContext? context) => Decrypt(cipherBytes, secretKeyOrPassphrase, publicParametersJson);

    CryptoOperationResult Decrypt(
        byte[] cipherBytes,
        string secretKeyBase64,
        string publicParametersJson,
        DecryptionContext? context)
        => Decrypt(cipherBytes, secretKeyBase64, publicParametersJson, context?.ToExecutionContext());
}
