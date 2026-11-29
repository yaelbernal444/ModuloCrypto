using Microsoft.EntityFrameworkCore;
using ModuloCrypto.Core.Contracts;
using ModuloCrypto.Core.Data;
using ModuloCrypto.Core.Models;
using ModuloCrypto.Network.V1;
using ModuloCrypto.Network.V2;
using ModuloCrypto.Security;
using ModuloCrypto.Security.Strategies;
using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace ModuloCrypto.Core.Services;

public sealed record SecretPromptSpec(
    string AlgorithmCode,
    string PrimaryFieldName,
    string ExpectedFormatHint,
    IReadOnlyList<string> RequiredFields,
    string OwnerNodeId);

public sealed record DecryptedPacketOutcome(
    RegistroCifrado Record,
    byte[] PlainBytes,
    string FileName,
    string Extension,
    string AlgorithmCode,
    string SourceNode,
    string? VerificationSummary,
    bool VerificationValid,
    string TriggeredBy);

public enum AcceptWorkflowStatus
{
    Decrypted,
    NeedsSecretKey,
    DecryptionFailed,
    MissingZip,
    Error
}

public sealed class AcceptWorkflowResult
{
    public AcceptWorkflowStatus Status { get; init; }
    public string Message { get; init; } = string.Empty;
    public DecryptedPacketOutcome? Outcome { get; init; }
    public SecretPromptSpec? PromptSpec { get; init; }
    public SolicitudEntrante? Solicitud { get; init; }
    public PeerNode? ResponsiblePeer { get; init; }
    public V2AlgorithmProfileDto? PeerAlgorithmProfile { get; init; }
    public Dictionary<string, string>? PublicParameters { get; init; }
    public string PublicParametersJson { get; init; } = "{}";
    public byte[]? CipherPayloadBytes { get; init; }
    public string PacketId { get; init; } = string.Empty;
    public string OriginalFileName { get; init; } = "archivo.bin";
    public string OriginalExtension { get; init; } = ".bin";
    public string AlgorithmCode { get; init; } = "AESGCM";
    public string ProducerNode { get; init; } = "EQ01";
    public string SourceNode { get; init; } = "EQ01";
    public string SignatureBase64 { get; init; } = string.Empty;
    public string KeyLinkDisplay { get; init; } = string.Empty;
    public List<string> Hops { get; init; } = new();
    public bool SignatureValid { get; init; }
    public bool HasSignature { get; init; }
    public bool PeerNeedsTofuConfirmation { get; init; }
    public string? RequestId { get; init; }
}

/// <summary>
/// Orquestador operativo desacoplado de UI para aceptar, rechazar y descifrar solicitudes entrantes.
/// Compartido entre la interfaz WinForms (FormDashboard) y el puente TelegramBotBridgeService.
/// </summary>
public static class PacketWorkflowService
{
    public static event Action<SolicitudEntrante>? OnRequestStatusChanged;
    public static event Action<DecryptedPacketOutcome>? OnPacketDecrypted;

    public static async Task<bool> RejectSolicitudAsync(
        int solicitudId,
        string triggeredBy,
        string? customDbPath = null,
        CancellationToken ct = default)
    {
        try
        {
            using var db = string.IsNullOrWhiteSpace(customDbPath)
                ? new AppDbContext()
                : new AppDbContext(customDbPath);

            var sol = await db.SolicitudesEntrantes.FindAsync(new object[] { solicitudId }, ct);
            if (sol == null) return false;

            sol.Estado = "Rechazada";
            await db.SaveChangesAsync(ct);

            NodeRuntimeState.AddNetworkLog("LOCAL", triggeredBy, "Solicitud", 200, $"Rechazada #{solicitudId}");
            OnRequestStatusChanged?.Invoke(sol);
            return true;
        }
        catch
        {
            return false;
        }
    }

    public static async Task<RegistroCifrado?> StoreSolicitudAsReceivedAsync(
        int solicitudId,
        AcceptWorkflowResult failedAttempt,
        string keyAttempt,
        string? customDbPath = null,
        CancellationToken ct = default)
    {
        using var db = string.IsNullOrWhiteSpace(customDbPath)
            ? new AppDbContext()
            : new AppDbContext(customDbPath);

        var sol = await db.SolicitudesEntrantes.FindAsync(new object[] { solicitudId }, ct);
        if (sol == null) return null;

        int userId = db.Usuarios.AsNoTracking().OrderBy(u => u.Id).Select(u => u.Id).FirstOrDefault();
        var rec = new RegistroCifrado
        {
            UsuarioId = userId,
            PacketId = failedAttempt.PacketId,
            NombreArchivo = failedAttempt.OriginalFileName,
            Extension = failedAttempt.OriginalExtension,
            BytesCifrados = Convert.ToBase64String(failedAttempt.CipherPayloadBytes ?? Array.Empty<byte>()),
            AlgoritmoCodigo = failedAttempt.AlgorithmCode,
            ParametrosPublicosJson = failedAttempt.PublicParametersJson,
            LlaveSecretaBase64 = keyAttempt ?? string.Empty,
            LinkDescifradoRemoto = failedAttempt.KeyLinkDisplay,
            NodoRaiz = failedAttempt.ProducerNode,
            FirmaRaizBase64 = failedAttempt.SignatureBase64,
            RutaSaltosJson = JsonSerializer.Serialize(failedAttempt.Hops),
            Origen = "Recibido",
            FechaOperacion = DateTime.Now
        };

        db.RegistrosCifrados.Add(rec);
        sol.Estado = "Aceptada";
        await db.SaveChangesAsync(ct);
        OnRequestStatusChanged?.Invoke(sol);
        return rec;
    }

    public static void NotifyLocalOrRemoteDecryption(DecryptedPacketOutcome outcome)
    {
        if (outcome == null) return;
        OnPacketDecrypted?.Invoke(outcome);
    }

    public static async Task<AcceptWorkflowResult> AcceptAndDecryptSolicitudAsync(
        int solicitudId,
        string? manualSecretInput,
        bool allowRemoteInverse,
        string triggeredBy,
        string? customDbPath = null,
        bool forceUnconfirmedRemote = false,
        Dictionary<string, string>? modalOptionsOverride = null,
        bool skipAutoKeyLookup = false,
        bool forceDirectRemote = false,
        CancellationToken ct = default)
    {
        try
        {
            using var db = string.IsNullOrWhiteSpace(customDbPath)
                ? new AppDbContext()
                : new AppDbContext(customDbPath);

            var sol = await db.SolicitudesEntrantes.FindAsync(new object[] { solicitudId }, ct);
            if (sol == null)
            {
                return new AcceptWorkflowResult
                {
                    Status = AcceptWorkflowStatus.Error,
                    Message = $"No se encontró la solicitud #{solicitudId}."
                };
            }

            if (string.IsNullOrWhiteSpace(sol.RutaZipTemporal) || !File.Exists(sol.RutaZipTemporal))
            {
                string fileName = Path.GetFileName(sol.RutaZipTemporal ?? sol.NombreZip ?? "");
                string candidate = !string.IsNullOrWhiteSpace(fileName)
                    ? Path.Combine(AppDbContext.IncomingPacketsDirectory, fileName)
                    : string.Empty;

                if (!string.IsNullOrWhiteSpace(candidate) && File.Exists(candidate))
                {
                    sol.RutaZipTemporal = candidate;
                    await db.SaveChangesAsync(ct);
                }
                else
                {
                    return new AcceptWorkflowResult
                    {
                        Status = AcceptWorkflowStatus.MissingZip,
                        Solicitud = sol,
                        Message = $"No se encontró en disco el archivo .zip temporal de la solicitud #{sol.Id} ({sol.NombreZip})."
                    };
                }
            }

            bool isV2Zip = IsV2ZipPackage(sol.RutaZipTemporal);
            return isV2Zip
                ? await AcceptV2SolicitudCoreAsync(db, sol, manualSecretInput, allowRemoteInverse, triggeredBy, forceUnconfirmedRemote, modalOptionsOverride, skipAutoKeyLookup, forceDirectRemote, ct)
                : await AcceptV1SolicitudCoreAsync(db, sol, manualSecretInput, allowRemoteInverse, triggeredBy, ct);
        }
        catch (OperationCanceledException)
        {
            return new AcceptWorkflowResult { Status = AcceptWorkflowStatus.Error, Message = "Operación cancelada." };
        }
        catch (Exception ex)
        {
            return new AcceptWorkflowResult { Status = AcceptWorkflowStatus.Error, Message = ex.Message };
        }
    }

    private static bool IsV2ZipPackage(string zipPath)
    {
        try
        {
            using var archive = System.IO.Compression.ZipFile.OpenRead(zipPath);
            var manEntry = archive.GetEntry("manifest.json");
            if (manEntry != null)
            {
                using var sr = new StreamReader(manEntry.Open(), Encoding.UTF8);
                string json = sr.ReadToEnd();
                if (json.Contains("\"version\"", StringComparison.OrdinalIgnoreCase) &&
                    json.Contains("\"2.0\"", StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
                if (json.Contains("\"NodoRaiz\"", StringComparison.Ordinal))
                    return false;
            }
            return archive.GetEntry("payload.bin") == null && NodeRuntimeState.IsV2;
        }
        catch
        {
            return NodeRuntimeState.IsV2;
        }
    }

    private static async Task<AcceptWorkflowResult> AcceptV2SolicitudCoreAsync(
        AppDbContext db,
        SolicitudEntrante sol,
        string? manualSecretInput,
        bool allowRemoteInverse,
        string triggeredBy,
        bool forceUnconfirmedRemote,
        Dictionary<string, string>? modalOptionsOverride,
        bool skipAutoKeyLookup,
        bool forceDirectRemote,
        CancellationToken ct)
    {
        var parsed = V2PacketZipService.ReadPacketZip(sol.RutaZipTemporal, enforceStrictSignature: true);
        string algCode = parsed.Manifest.AlgorithmCode.Trim().ToUpperInvariant();
        var pubParams = parsed.Manifest.PublicParameters;
        string pubJson = JsonSerializer.Serialize(pubParams);

        var hops = new List<string> { parsed.Manifest.ProducerNode };
        if (!hops.Contains(parsed.Manifest.SourceNode))
            hops.Add(parsed.Manifest.SourceNode);
        if (!hops.Contains(NodeRuntimeState.CurrentNodeId))
            hops.Add(NodeRuntimeState.CurrentNodeId);

        bool isV3Local = pubParams.TryGetValue("mode", out var modeStr) &&
                         string.Equals(modeStr.Trim(), "v3-local", StringComparison.OrdinalIgnoreCase);

        string? lookupKeyId = !string.IsNullOrWhiteSpace(parsed.Manifest.KeyRef?.KeyId)
            ? parsed.Manifest.KeyRef.KeyId.Trim()
            : (pubParams.TryGetValue("keyId", out var pubKid) && !string.IsNullOrWhiteSpace(pubKid)
                ? pubKid.Trim()
                : null);

        string keyRefDisplay = lookupKeyId ?? $"owner={parsed.Manifest.ProducerNode}";
        string preferredOwner = isV3Local
            ? parsed.Manifest.ProducerNode
            : (!string.IsNullOrWhiteSpace(parsed.Manifest.KeyRef?.OwnerNode)
                ? parsed.Manifest.KeyRef.OwnerNode
                : parsed.Manifest.ProducerNode);

        var ownerPeer = ResolveBestPeerForAlgorithm(algCode, preferredOwner, forceProducerFirst: isV3Local);
        bool ownerIsSelf = ownerPeer != null &&
                           string.Equals(ownerPeer.NodeId, NodeRuntimeState.CurrentNodeId, StringComparison.OrdinalIgnoreCase);

        if (allowRemoteInverse && !ownerIsSelf && ownerPeer != null && !ownerPeer.HasThumbprintMismatch &&
            (!ownerPeer.IsOnline || string.IsNullOrWhiteSpace(ownerPeer.CertificatePem)))
        {
            try
            {
                await V2NetworkClient.PingNodeAsync(ownerPeer, customTimeoutMs: 1100);
            }
            catch { }
        }

        bool ownerAvailable = allowRemoteInverse && !ownerIsSelf && ownerPeer != null && ownerPeer.IsOnline && !ownerPeer.HasThumbprintMismatch;
        V2AlgorithmProfileDto? profile = null;
        if (ownerAvailable)
        {
            try
            {
                profile = await V2NetworkClient.GetOrFetchPeerAlgorithmProfileAsync(ownerPeer!, algCode, 1200);
            }
            catch { }
        }

        bool isNaturallySecretlessOnInverse =
            algCode is "HASHSHA" or "RSA" or "ECC" or "DIFFIEHELLMAN" or "DIGITALSIG" or "QUANTUMPQC" or "LAGRANGESHAMIR" or "MILLERRABIN" ||
            (profile?.RequiresSecretOnInverse == false && (profile.ResolveSecretFieldNames().Count == 0));

        string effectiveExt = string.IsNullOrWhiteSpace(parsed.Manifest.OriginalExtension) ? ".bin" : parsed.Manifest.OriginalExtension;
        string effectiveFileName = string.IsNullOrWhiteSpace(parsed.Manifest.OriginalFileName) ? $"paquete{effectiveExt}" : parsed.Manifest.OriginalFileName;

        AcceptWorkflowResult BuildBaseContextResult(AcceptWorkflowStatus st, string msg) => new()
        {
            Status = st,
            Message = msg,
            Solicitud = sol,
            ResponsiblePeer = ownerPeer,
            PeerAlgorithmProfile = profile,
            PublicParameters = pubParams,
            PublicParametersJson = pubJson,
            CipherPayloadBytes = parsed.PayloadBytes,
            PacketId = parsed.Manifest.PacketId,
            OriginalFileName = effectiveFileName,
            OriginalExtension = effectiveExt,
            AlgorithmCode = algCode,
            ProducerNode = parsed.Manifest.ProducerNode,
            SourceNode = parsed.Manifest.SourceNode,
            SignatureBase64 = parsed.Manifest.ManifestSignatureBase64,
            KeyLinkDisplay = keyRefDisplay,
            Hops = hops,
            SignatureValid = parsed.SignatureValid && parsed.IntegrityValid,
            HasSignature = true,
            RequestId = parsed.Manifest.RequestId,
            PromptSpec = BuildSecretPromptSpec(algCode, ownerPeer?.NodeId ?? preferredOwner, profile)
        };

        // 1. Buscar llave local ya almacenada en SQLite (si no se pasó una llave manual explícita distinta)
        if (manualSecretInput == null && !skipAutoKeyLookup)
        {
            var localMatch = db.RegistrosCifrados.AsNoTracking().FirstOrDefault(r =>
                (lookupKeyId != null && r.PacketId == lookupKeyId) || r.PacketId == parsed.Manifest.PacketId);

            if (localMatch != null && !string.IsNullOrWhiteSpace(localMatch.LlaveSecretaBase64))
            {
                string effPubJson = string.IsNullOrWhiteSpace(pubJson) || pubJson == "{}"
                    ? localMatch.ParametrosPublicosJson
                    : pubJson;

                try
                {
                    var decCtx = new DecryptionContext(
                        PacketId: parsed.Manifest.PacketId,
                        RequestId: parsed.Manifest.RequestId,
                        OriginalFileName: effectiveFileName,
                        OriginalExtension: effectiveExt);

                    var decRes = CryptoCatalog.GetStrategy(algCode).Decrypt(parsed.PayloadBytes, localMatch.LlaveSecretaBase64, effPubJson, decCtx);
                    string? verSummary = algCode is "HASHSHA" or "HMACSHA256" || !decRes.Success ? decRes.Summary : null;
                    return await CompleteDecryptionAndPersistAsync(
                        db, sol, parsed.Manifest.PacketId, effectiveFileName, effectiveExt, parsed.PayloadBytes,
                        decRes.OutputBytes, algCode, effPubJson, localMatch.LlaveSecretaBase64, keyRefDisplay,
                        parsed.Manifest.ProducerNode, parsed.Manifest.ManifestSignatureBase64, hops,
                        parsed.SignatureValid && parsed.IntegrityValid, true, verSummary, decRes.Success, triggeredBy, ct);
                }
                catch
                {
                    // Continuar con flujo remoto o solicitud de clave
                }
            }
        }

        // 2. Resolución automática sin clave manual (algoritmo sin secreto, keyId / v3-local, endpoint /api/crypto/decrypt/{packetId} o solicitud remota directa)
        if (manualSecretInput == null && !skipAutoKeyLookup)
        {
            string lastAutoErr = string.Empty;
            if (isNaturallySecretlessOnInverse || !string.IsNullOrWhiteSpace(lookupKeyId) || forceDirectRemote)
            {
                if (ownerAvailable)
                {
                    try
                    {
                        var (_, autoOpts) = BuildV2SecretsAndOptionsFromInput(algCode, null, pubParams);
                        var (invOk, plainRemote, resZip, invErr) = await V2NetworkClient.CallRemoteInverseAsync(
                            ownerPeer!,
                            algCode,
                            parsed.Manifest.PacketId,
                            parsed.PayloadBytes,
                            pubParams,
                            keyId: lookupKeyId,
                            options: modalOptionsOverride ?? autoOpts);

                        if (!invOk && File.Exists(sol.RutaZipTemporal) && invErr.Contains("package", StringComparison.OrdinalIgnoreCase))
                        {
                            byte[] zipBytes = await File.ReadAllBytesAsync(sol.RutaZipTemporal, ct);
                            (invOk, plainRemote, resZip, invErr) = await V2NetworkClient.CallRemoteInverseAsync(
                                ownerPeer!,
                                algCode,
                                parsed.Manifest.PacketId,
                                zipBytes,
                                pubParams,
                                keyId: lookupKeyId,
                                options: modalOptionsOverride ?? autoOpts);
                        }

                        if (invOk && plainRemote != null)
                        {
                            string remoteLink = lookupKeyId != null
                                ? $"keyRef://{ownerPeer!.NodeId}/{lookupKeyId}"
                                : $"remote://{ownerPeer!.NodeId}/{parsed.Manifest.PacketId}";

                            string? verSummary = resZip?.Manifest.Verification != null
                                ? resZip.Manifest.Verification.Detail
                                : (algCode is "HASHSHA" or "HMACSHA256"
                                    ? $"VERIFICACIÓN VÁLIDA ({algCode}) confirmada por {ownerPeer.NodeId}."
                                    : null);
                            bool verValid = resZip?.Manifest.Verification?.Valid ?? true;

                            return await CompleteDecryptionAndPersistAsync(
                                db, sol, parsed.Manifest.PacketId, effectiveFileName, effectiveExt, parsed.PayloadBytes,
                                plainRemote, algCode, pubJson, string.Empty, remoteLink,
                                parsed.Manifest.ProducerNode, parsed.Manifest.ManifestSignatureBase64, hops,
                                parsed.SignatureValid && parsed.IntegrityValid, true, verSummary, verValid, triggeredBy, ct);
                        }

                        lastAutoErr = invErr;
                    }
                    catch (Exception remoteEx)
                    {
                        lastAutoErr = remoteEx.Message;
                    }
                }

                // Respaldo automático GET /api/crypto/decrypt/{packetId}
                var (keyFound, keyPlain, keyUsed, keyVerSum, keyVerValid, keyErr) =
                    await TryFetchKeyFromCompatDecryptEndpointAsync(sol, ownerPeer, parsed.Manifest.PacketId, parsed.Manifest.RequestId, effectiveFileName, effectiveExt, algCode, pubJson, parsed.PayloadBytes);
                if (keyFound && keyPlain != null)
                {
                    return await CompleteDecryptionAndPersistAsync(
                        db, sol, parsed.Manifest.PacketId, effectiveFileName, effectiveExt, parsed.PayloadBytes,
                        keyPlain, algCode, pubJson, keyUsed, keyRefDisplay,
                        parsed.Manifest.ProducerNode, parsed.Manifest.ManifestSignatureBase64, hops,
                        parsed.SignatureValid && parsed.IntegrityValid, true, keyVerSum, keyVerValid, triggeredBy, ct);
                }
                if (string.IsNullOrWhiteSpace(lastAutoErr))
                    lastAutoErr = keyErr;
            }

            // HASHSHA siempre puede verificarse localmente sin pedir secreto
            if (algCode == "HASHSHA")
            {
                var decCtx = new DecryptionContext(
                    PacketId: parsed.Manifest.PacketId,
                    RequestId: parsed.Manifest.RequestId,
                    OriginalFileName: effectiveFileName,
                    OriginalExtension: effectiveExt);
                var decRes = CryptoCatalog.GetStrategy(algCode).Decrypt(parsed.PayloadBytes, string.Empty, pubJson, decCtx);
                return await CompleteDecryptionAndPersistAsync(
                    db, sol, parsed.Manifest.PacketId, effectiveFileName, effectiveExt, parsed.PayloadBytes,
                    decRes.OutputBytes, algCode, pubJson, string.Empty, keyRefDisplay,
                    parsed.Manifest.ProducerNode, parsed.Manifest.ManifestSignatureBase64, hops,
                    parsed.SignatureValid && parsed.IntegrityValid, true, decRes.Summary, decRes.Success, triggeredBy, ct);
            }

            if (isNaturallySecretlessOnInverse && !string.IsNullOrWhiteSpace(lastAutoErr))
            {
                return BuildBaseContextResult(
                    AcceptWorkflowStatus.NeedsSecretKey,
                    $"No se pudo completar el descifrado automático en {ownerPeer?.NodeId ?? preferredOwner}: {lastAutoErr}");
            }

            return BuildBaseContextResult(
                AcceptWorkflowStatus.NeedsSecretKey,
                $"El paquete {parsed.Manifest.PacketId} ({algCode}) requiere secreto de descifrado.");
        }

        // 3. Con secreto manual proporcionado (o intento local directo con secreto vacío opcional)
        string? remoteFailureDetail = null;
        var effectiveModalPubJson = MergeLocalOptionsIntoPubParams(pubJson, modalOptionsOverride);
        var effectiveFlatPubParams = V2PacketZipService.ParseFlatPublicParameters(effectiveModalPubJson);

        if (allowRemoteInverse && ownerAvailable)
        {
            if (ownerPeer!.IsConfirmed || forceUnconfirmedRemote)
            {
                try
                {
                    var (secretsDict, optsDict) = BuildV2SecretsAndOptionsFromInput(algCode, manualSecretInput, effectiveFlatPubParams);
                    var (invOk, plainRemote, resZip, invErr) = await V2NetworkClient.CallRemoteInverseAsync(
                        ownerPeer,
                        algCode,
                        parsed.Manifest.PacketId,
                        parsed.PayloadBytes,
                        effectiveFlatPubParams,
                        keyId: lookupKeyId,
                        secretsDictionary: secretsDict,
                        options: modalOptionsOverride ?? optsDict);

                    if (invOk && plainRemote != null)
                    {
                        string? verSummary = resZip?.Manifest.Verification != null
                            ? resZip.Manifest.Verification.Detail
                            : (algCode is "HASHSHA" or "HMACSHA256"
                                ? $"VERIFICACIÓN VÁLIDA ({algCode}) confirmada por {ownerPeer.NodeId}."
                                : null);
                        bool verValid = resZip?.Manifest.Verification?.Valid ?? true;

                        return await CompleteDecryptionAndPersistAsync(
                            db, sol, parsed.Manifest.PacketId, effectiveFileName, effectiveExt, parsed.PayloadBytes,
                            plainRemote, algCode, pubJson, manualSecretInput ?? string.Empty,
                            lookupKeyId != null ? $"keyRef://{ownerPeer.NodeId}/{lookupKeyId}" : $"remote://{ownerPeer.NodeId}/{parsed.Manifest.PacketId}",
                            parsed.Manifest.ProducerNode, parsed.Manifest.ManifestSignatureBase64, hops,
                            parsed.SignatureValid && parsed.IntegrityValid, true, verSummary, verValid, triggeredBy, ct);
                    }

                    remoteFailureDetail = $"{ownerPeer.NodeId}: {invErr}";
                }
                catch (Exception remoteEx)
                {
                    remoteFailureDetail = $"{ownerPeer.NodeId}: {remoteEx.Message}";
                }
            }
            else if (string.Equals(triggeredBy, "PC", StringComparison.OrdinalIgnoreCase))
            {
                var tofuRes = BuildBaseContextResult(
                    AcceptWorkflowStatus.DecryptionFailed,
                    $"El nodo dueño {ownerPeer.NodeId} ({ownerPeer.BaseUrl}) está Online pero pendiente de confirmación TOFU.");
                return new AcceptWorkflowResult
                {
                    Status = tofuRes.Status,
                    Message = tofuRes.Message,
                    Solicitud = tofuRes.Solicitud,
                    ResponsiblePeer = tofuRes.ResponsiblePeer,
                    PeerAlgorithmProfile = tofuRes.PeerAlgorithmProfile,
                    PublicParameters = tofuRes.PublicParameters,
                    PublicParametersJson = tofuRes.PublicParametersJson,
                    CipherPayloadBytes = tofuRes.CipherPayloadBytes,
                    PacketId = tofuRes.PacketId,
                    OriginalFileName = tofuRes.OriginalFileName,
                    OriginalExtension = tofuRes.OriginalExtension,
                    AlgorithmCode = tofuRes.AlgorithmCode,
                    ProducerNode = tofuRes.ProducerNode,
                    SourceNode = tofuRes.SourceNode,
                    SignatureBase64 = tofuRes.SignatureBase64,
                    KeyLinkDisplay = tofuRes.KeyLinkDisplay,
                    Hops = tofuRes.Hops,
                    SignatureValid = tofuRes.SignatureValid,
                    HasSignature = tofuRes.HasSignature,
                    PromptSpec = tofuRes.PromptSpec,
                    RequestId = tofuRes.RequestId,
                    PeerNeedsTofuConfirmation = true
                };
            }
        }

        // Respaldo automático en local (KeyInputParser + alias tolerantes)
        try
        {
            var decCtx = new DecryptionContext(
                PacketId: parsed.Manifest.PacketId,
                RequestId: parsed.Manifest.RequestId,
                OriginalFileName: effectiveFileName,
                OriginalExtension: effectiveExt);

            var strategy = CryptoCatalog.GetStrategy(algCode);
            var decRes = strategy.Decrypt(parsed.PayloadBytes, manualSecretInput ?? string.Empty, effectiveModalPubJson, decCtx);

            if (algCode == "HMACSHA256" && !decRes.Success)
            {
                throw new CryptographicException(decRes.Summary);
            }

            string? verSummary = algCode is "HASHSHA" or "HMACSHA256" || !decRes.Success ? decRes.Summary : null;
            return await CompleteDecryptionAndPersistAsync(
                db, sol, parsed.Manifest.PacketId, effectiveFileName, effectiveExt, parsed.PayloadBytes,
                decRes.OutputBytes, algCode, effectiveModalPubJson, manualSecretInput ?? string.Empty, keyRefDisplay,
                parsed.Manifest.ProducerNode, parsed.Manifest.ManifestSignatureBase64, hops,
                parsed.SignatureValid && parsed.IntegrityValid, true, verSummary, decRes.Success, triggeredBy, ct);
        }
        catch (Exception decEx)
        {
            string combinedErr = remoteFailureDetail != null
                ? $"Remoto ({remoteFailureDetail}) | Local ({decEx.Message})"
                : decEx.Message;

            return BuildBaseContextResult(AcceptWorkflowStatus.DecryptionFailed, combinedErr);
        }
    }

    private static async Task<AcceptWorkflowResult> AcceptV1SolicitudCoreAsync(
        AppDbContext db,
        SolicitudEntrante sol,
        string? manualSecretInput,
        bool allowRemoteKey,
        string triggeredBy,
        CancellationToken ct)
    {
        var parsed = V1PacketZipService.ReadPacketZip(sol.RutaZipTemporal);
        string pubJson = parsed.Manifest.ParametrosPublicosJson;
        string algCode = parsed.Manifest.AlgoritmoCodigo.Trim().ToUpperInvariant();
        string fileName = string.IsNullOrWhiteSpace(parsed.Manifest.NombreArchivo) ? "archivo.bin" : parsed.Manifest.NombreArchivo;
        string ext = string.IsNullOrWhiteSpace(parsed.Manifest.Extension) ? ".bin" : parsed.Manifest.Extension;
        var hops = parsed.Manifest.RutaSaltos ?? new List<string> { parsed.Manifest.NodoRaiz };
        if (!hops.Contains(NodeRuntimeState.CurrentNodeId))
            hops.Add(NodeRuntimeState.CurrentNodeId);

        string? resolvedKey = manualSecretInput;
        if (string.IsNullOrWhiteSpace(resolvedKey))
        {
            var localMatch = db.RegistrosCifrados.AsNoTracking().FirstOrDefault(r => r.PacketId == parsed.Manifest.PacketId);
            if (localMatch != null && !string.IsNullOrWhiteSpace(localMatch.LlaveSecretaBase64))
            {
                resolvedKey = localMatch.LlaveSecretaBase64;
                if (string.IsNullOrWhiteSpace(pubJson) || pubJson == "{}")
                    pubJson = localMatch.ParametrosPublicosJson;
            }
        }

        if (string.IsNullOrWhiteSpace(resolvedKey) && allowRemoteKey &&
            !string.IsNullOrWhiteSpace(parsed.Manifest.LinkDescifradoRemoto))
        {
            var remoteKey = await V1NetworkClient.RequestRemoteKeyAsync(parsed.Manifest.LinkDescifradoRemoto);
            if (remoteKey.Success && !string.IsNullOrWhiteSpace(remoteKey.LlaveSecretaBase64))
            {
                resolvedKey = remoteKey.LlaveSecretaBase64;
                if (string.IsNullOrWhiteSpace(pubJson) || pubJson == "{}")
                    pubJson = remoteKey.ParametrosPublicosJson;
            }
        }

        if (string.IsNullOrWhiteSpace(resolvedKey) && algCode != "HASHSHA")
        {
            return new AcceptWorkflowResult
            {
                Status = AcceptWorkflowStatus.NeedsSecretKey,
                Solicitud = sol,
                PacketId = parsed.Manifest.PacketId,
                OriginalFileName = fileName,
                OriginalExtension = ext,
                AlgorithmCode = algCode,
                ProducerNode = parsed.Manifest.NodoRaiz,
                SourceNode = parsed.Manifest.SourceIp,
                SignatureBase64 = parsed.Manifest.FirmaRaizBase64,
                KeyLinkDisplay = parsed.Manifest.LinkDescifradoRemoto,
                PublicParametersJson = pubJson,
                CipherPayloadBytes = parsed.PayloadBytes,
                Hops = hops,
                SignatureValid = parsed.SignatureValid && parsed.IntegrityValid,
                HasSignature = parsed.HasSignature,
                PromptSpec = BuildSecretPromptSpec(algCode, parsed.Manifest.NodoRaiz, null),
                Message = $"La solicitud v1.0 #{sol.Id} ({algCode}) requiere clave de descifrado."
            };
        }

        try
        {
            var decCtx = new DecryptionContext(
                PacketId: parsed.Manifest.PacketId,
                OriginalFileName: fileName,
                OriginalExtension: ext);
            var res = CryptoCatalog.GetStrategy(algCode).Decrypt(parsed.PayloadBytes, resolvedKey ?? string.Empty, pubJson, decCtx);
            string? verSummary = algCode is "HASHSHA" or "HMACSHA256" || !res.Success ? res.Summary : null;
            return await CompleteDecryptionAndPersistAsync(
                db, sol, parsed.Manifest.PacketId, fileName, ext, parsed.PayloadBytes,
                res.OutputBytes, algCode, pubJson, resolvedKey ?? string.Empty, parsed.Manifest.LinkDescifradoRemoto,
                parsed.Manifest.NodoRaiz, parsed.Manifest.FirmaRaizBase64, hops,
                parsed.SignatureValid && parsed.IntegrityValid, parsed.HasSignature, verSummary, res.Success, triggeredBy, ct);
        }
        catch (Exception ex)
        {
            return new AcceptWorkflowResult
            {
                Status = AcceptWorkflowStatus.DecryptionFailed,
                Solicitud = sol,
                PacketId = parsed.Manifest.PacketId,
                OriginalFileName = fileName,
                OriginalExtension = ext,
                AlgorithmCode = algCode,
                ProducerNode = parsed.Manifest.NodoRaiz,
                SourceNode = parsed.Manifest.SourceIp,
                SignatureBase64 = parsed.Manifest.FirmaRaizBase64,
                KeyLinkDisplay = parsed.Manifest.LinkDescifradoRemoto,
                PublicParametersJson = pubJson,
                CipherPayloadBytes = parsed.PayloadBytes,
                Hops = hops,
                SignatureValid = parsed.SignatureValid && parsed.IntegrityValid,
                HasSignature = parsed.HasSignature,
                PromptSpec = BuildSecretPromptSpec(algCode, parsed.Manifest.NodoRaiz, null),
                Message = ex.Message
            };
        }
    }

    private static async Task<(bool Ok, byte[]? PlainBytes, string KeyUsed, string? VerSummary, bool VerValid, string Error)>
        TryFetchKeyFromCompatDecryptEndpointAsync(
            SolicitudEntrante sol,
            PeerNode? ownerPeer,
            string packetId,
            string? requestId,
            string fileName,
            string ext,
            string algCode,
            string pubJson,
            byte[] cipherBytes)
    {
        var fallbackUrls = new List<string>();
        if (ownerPeer != null)
            fallbackUrls.Add($"{ownerPeer.BaseUrl.TrimEnd('/')}/api/crypto/decrypt/{packetId}");
        if (!string.IsNullOrWhiteSpace(sol.IpOrigen) && IPAddress.TryParse(sol.IpOrigen, out _))
        {
            var srcPeer = NodeRuntimeState.NetworkPeers.FirstOrDefault(p =>
                string.Equals(p.NodeId, sol.NodoOrigen, StringComparison.OrdinalIgnoreCase));
            int srcPort = srcPeer?.Port ?? 5000;
            fallbackUrls.Add($"http://{sol.IpOrigen}:{srcPort}/api/crypto/decrypt/{packetId}");
        }

        string lastErr = string.Empty;
        foreach (string keyUrl in fallbackUrls.Distinct(StringComparer.OrdinalIgnoreCase))
        {
            try
            {
                var remoteKey = await V1NetworkClient.RequestRemoteKeyAsync(keyUrl);
                if (remoteKey.Success && !string.IsNullOrWhiteSpace(remoteKey.LlaveSecretaBase64))
                {
                    try
                    {
                        string effPub = !string.IsNullOrWhiteSpace(pubJson) && pubJson != "{}"
                            ? pubJson
                            : remoteKey.ParametrosPublicosJson;
                        var decCtx = new DecryptionContext(
                            PacketId: packetId,
                            RequestId: requestId,
                            OriginalFileName: fileName,
                            OriginalExtension: ext);
                        var decRes = CryptoCatalog.GetStrategy(algCode).Decrypt(cipherBytes, remoteKey.LlaveSecretaBase64, effPub, decCtx);
                        string? verSum = algCode is "HASHSHA" or "HMACSHA256" || !decRes.Success ? decRes.Summary : null;
                        return (true, decRes.OutputBytes, remoteKey.LlaveSecretaBase64, verSum, decRes.Success, string.Empty);
                    }
                    catch (Exception ex)
                    {
                        lastErr = $"Llave obtenida de {keyUrl}, pero falló al descifrar: {ex.Message}";
                    }
                }
                else if (!string.IsNullOrWhiteSpace(remoteKey.Message))
                {
                    lastErr = remoteKey.Message;
                }
            }
            catch (Exception netEx)
            {
                lastErr = netEx.Message;
            }
        }

        return (false, null, string.Empty, null, true, lastErr);
    }

    private static async Task<AcceptWorkflowResult> CompleteDecryptionAndPersistAsync(
        AppDbContext db,
        SolicitudEntrante sol,
        string packetId,
        string fileName,
        string ext,
        byte[] cipherBytes,
        byte[] plainBytes,
        string algCode,
        string pubJson,
        string secretKey,
        string keyLink,
        string producerNode,
        string signatureBase64,
        List<string> hops,
        bool sigValid,
        bool hasSignature,
        string? verSummary,
        bool verValid,
        string triggeredBy,
        CancellationToken ct)
    {
        string finalExt = ext;
        string finalName = Path.GetFileName(fileName);
        if (algCode.Equals("LSBSTEGO", StringComparison.OrdinalIgnoreCase) &&
            finalExt.Equals(".png", StringComparison.OrdinalIgnoreCase))
        {
            finalExt = DetectLikelyExtension(plainBytes);
            finalName = Path.ChangeExtension(finalName, finalExt);
        }

        int userId = db.Usuarios.AsNoTracking().OrderBy(u => u.Id).Select(u => u.Id).FirstOrDefault();

        var registro = new RegistroCifrado
        {
            UsuarioId = userId,
            PacketId = packetId,
            NombreArchivo = finalName,
            Extension = finalExt,
            BytesCifrados = Convert.ToBase64String(cipherBytes),
            AlgoritmoCodigo = algCode,
            ParametrosPublicosJson = pubJson,
            LlaveSecretaBase64 = secretKey ?? string.Empty,
            LinkDescifradoRemoto = keyLink,
            NodoRaiz = producerNode,
            FirmaRaizBase64 = signatureBase64,
            RutaSaltosJson = JsonSerializer.Serialize(hops),
            Origen = "Recibido",
            FechaOperacion = DateTime.Now
        };

        db.RegistrosCifrados.Add(registro);
        sol.Estado = "Aceptada";
        await db.SaveChangesAsync(ct);

        var outcome = new DecryptedPacketOutcome(
            Record: registro,
            PlainBytes: plainBytes,
            FileName: finalName,
            Extension: finalExt,
            AlgorithmCode: algCode,
            SourceNode: producerNode,
            VerificationSummary: verSummary,
            VerificationValid: verValid,
            TriggeredBy: triggeredBy);

        NodeRuntimeState.AddNetworkLog("LOCAL", triggeredBy, "Descifrado", 200, $"{algCode} ({finalName}, {plainBytes.Length} B)");
        OnRequestStatusChanged?.Invoke(sol);
        OnPacketDecrypted?.Invoke(outcome);

        return new AcceptWorkflowResult
        {
            Status = AcceptWorkflowStatus.Decrypted,
            Message = "Descifrado completado con éxito.",
            Outcome = outcome,
            Solicitud = sol,
            PacketId = packetId,
            OriginalFileName = finalName,
            OriginalExtension = finalExt,
            AlgorithmCode = algCode,
            ProducerNode = producerNode,
            SourceNode = sol.NodoOrigen,
            SignatureBase64 = signatureBase64,
            KeyLinkDisplay = keyLink,
            PublicParametersJson = pubJson,
            CipherPayloadBytes = cipherBytes,
            Hops = hops,
            SignatureValid = sigValid,
            HasSignature = hasSignature
        };
    }

    public static PeerNode? ResolveBestPeerForAlgorithm(string algCode, string? preferredNodeId = null, bool forceProducerFirst = false)
    {
        string normAlg = (algCode ?? "").Trim().ToUpperInvariant();

        if (forceProducerFirst &&
            !string.IsNullOrWhiteSpace(preferredNodeId) &&
            !string.Equals(preferredNodeId, NodeRuntimeState.CurrentNodeId, StringComparison.OrdinalIgnoreCase))
        {
            var exactProd = NodeRuntimeState.NetworkPeers.FirstOrDefault(p =>
                string.Equals(p.NodeId, preferredNodeId, StringComparison.OrdinalIgnoreCase) && !p.HasThumbprintMismatch);
            if (exactProd != null)
                return exactProd;
        }

        if (!string.IsNullOrWhiteSpace(preferredNodeId) &&
            !string.Equals(preferredNodeId, NodeRuntimeState.CurrentNodeId, StringComparison.OrdinalIgnoreCase))
        {
            var pref = NodeRuntimeState.NetworkPeers.FirstOrDefault(p =>
                string.Equals(p.NodeId, preferredNodeId, StringComparison.OrdinalIgnoreCase) && !p.HasThumbprintMismatch);
            if (pref != null && (PeerAdvertisesAlgorithm(pref, normAlg) || pref.IsOnline))
                return pref;
        }

        var advertisingPeers = NodeRuntimeState.NetworkPeers
            .Where(p => !string.Equals(p.NodeId, NodeRuntimeState.CurrentNodeId, StringComparison.OrdinalIgnoreCase) &&
                        !p.HasThumbprintMismatch &&
                        PeerAdvertisesAlgorithm(p, normAlg))
            .OrderByDescending(p => p.IsOnline)
            .ThenByDescending(p => p.IsConfirmed)
            .ToList();

        if (advertisingPeers.Count > 0)
            return advertisingPeers[0];

        if (!string.IsNullOrWhiteSpace(preferredNodeId) &&
            !string.Equals(preferredNodeId, NodeRuntimeState.CurrentNodeId, StringComparison.OrdinalIgnoreCase))
        {
            var prefFallback = NodeRuntimeState.NetworkPeers.FirstOrDefault(p =>
                string.Equals(p.NodeId, preferredNodeId, StringComparison.OrdinalIgnoreCase) && !p.HasThumbprintMismatch);
            if (prefFallback != null)
                return prefFallback;
        }

        string staticOwner = NodeRuntimeState.GetOwnerNodeForAlgorithm(normAlg);
        if (!string.Equals(staticOwner, NodeRuntimeState.CurrentNodeId, StringComparison.OrdinalIgnoreCase))
        {
            return NodeRuntimeState.NetworkPeers.FirstOrDefault(p =>
                string.Equals(p.NodeId, staticOwner, StringComparison.OrdinalIgnoreCase));
        }

        return null;
    }

    public static bool PeerAdvertisesAlgorithm(PeerNode peer, string algCode)
    {
        if (string.IsNullOrWhiteSpace(peer.AlgorithmsJson) || string.IsNullOrWhiteSpace(algCode))
            return false;
        try
        {
            var list = JsonSerializer.Deserialize<List<string>>(peer.AlgorithmsJson);
            return list != null && list.Any(a => string.Equals(a, algCode, StringComparison.OrdinalIgnoreCase));
        }
        catch
        {
            return peer.AlgorithmsJson.Contains(algCode, StringComparison.OrdinalIgnoreCase);
        }
    }

    public static SecretPromptSpec BuildSecretPromptSpec(string algCode, string ownerNodeId, V2AlgorithmProfileDto? profile = null)
    {
        string normAlg = (algCode ?? "").Trim().ToUpperInvariant();
        var profileFields = profile?.ResolveSecretFieldNames() ?? new List<string>();

        return normAlg switch
        {
            "CAESAR" => new SecretPromptSpec(normAlg, "shift", "Entero de desplazamiento (ej. 3)", profileFields.Count > 0 ? profileFields : new[] { "shift" }, ownerNodeId),
            "VIGENERE" => new SecretPromptSpec(normAlg, "key", "Texto/frase o Base64 (ej. CRIPTOGRAFIA)", profileFields.Count > 0 ? profileFields : new[] { "key" }, ownerNodeId),
            "XORASM" => new SecretPromptSpec(normAlg, "key", "Llave de 1 a 8 bytes UTF-8/Hex/Base64 (ej. clave123)", profileFields.Count > 0 ? profileFields : new[] { "key" }, ownerNodeId),
            "EUCLIDESAFFINE" => new SecretPromptSpec(normAlg, "a,b", "Par de enteros separados por coma: a,b (ej. 5,8)", new[] { "a", "b" }, ownerNodeId),
            "HMACSHA256" => new SecretPromptSpec(normAlg, "key", "Llave HMAC en Base64 >= 32 B, Hex o frase UTF-8", profileFields.Count > 0 ? profileFields : new[] { "key" }, ownerNodeId),
            "AESGCM" or "CHACHA20" => new SecretPromptSpec(normAlg, "key", "Llave Base64 (16/32 B), Hex o passphrase", new[] { "key" }, ownerNodeId),
            "DES" => new SecretPromptSpec(normAlg, "key", "Llave Base64 (8 B), Hex o passphrase", new[] { "key" }, ownerNodeId),
            "TRIPLEDES" => new SecretPromptSpec(normAlg, "key", "Llave Base64 (16/24 B), Hex o passphrase", new[] { "key" }, ownerNodeId),
            "FISHERYATES" => new SecretPromptSpec(normAlg, "seed", "Semilla Base64, Hex o frase UTF-8", new[] { "seed" }, ownerNodeId),
            "LORENZSZ40" => new SecretPromptSpec(normAlg, "wheelStarts", "Estado inicial de rotores o semilla Base64", profileFields.Count > 0 ? profileFields : new[] { "wheelStarts" }, ownerNodeId),
            "LSBSTEGO" => new SecretPromptSpec(normAlg, "password", "Contraseña opcional (o envía texto vacío / '.' si no aplica)", new[] { "password" }, ownerNodeId),
            _ => new SecretPromptSpec(normAlg, "key", "Llave o parámetro secreto requerido", profileFields.Count > 0 ? profileFields : new[] { "key" }, ownerNodeId)
        };
    }

    public static (Dictionary<string, string>? Secrets, Dictionary<string, string>? Options) BuildV2SecretsAndOptionsFromInput(
        string algCode,
        string? rawSecretInput,
        Dictionary<string, string> pubParams)
    {
        string normAlg = algCode.Trim().ToUpperInvariant();
        string trimmed = (rawSecretInput ?? string.Empty).Trim();

        if (normAlg == "HASHSHA")
        {
            string hAlg = pubParams.TryGetValue("hashAlgorithm", out var pubH) && !string.IsNullOrWhiteSpace(pubH)
                ? pubH.Trim()
                : "SHA-256";
            return (null, new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["hashAlgorithm"] = hAlg });
        }

        if (normAlg == "HMACSHA256")
        {
            string mAlg = pubParams.TryGetValue("macAlgorithm", out var pubM) && !string.IsNullOrWhiteSpace(pubM)
                ? pubM.Trim()
                : "HMAC-SHA256";
            var opts = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["macAlgorithm"] = mAlg };
            var sec = string.IsNullOrWhiteSpace(trimmed)
                ? null
                : new Dictionary<string, string>(StringComparer.Ordinal) { ["key"] = trimmed };
            return (sec, opts);
        }

        if (normAlg is "RSA" or "ECC" or "DIFFIEHELLMAN" or "DIGITALSIG" or "QUANTUMPQC" or "LAGRANGESHAMIR" or "MILLERRABIN")
        {
            return (null, null);
        }

        if (string.IsNullOrWhiteSpace(trimmed))
            return (null, null);

        if (normAlg == "CAESAR")
        {
            string shiftStr = KeyInputParser.TryParseIntegerKey(trimmed, out int shiftVal)
                ? shiftVal.ToString(CultureInfo.InvariantCulture)
                : trimmed;
            Dictionary<string, string>? opts = null;
            if (pubParams.TryGetValue("alphabet", out var alph) && !string.IsNullOrWhiteSpace(alph))
                opts = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["alphabet"] = alph.Trim() };
            return (new Dictionary<string, string>(StringComparer.Ordinal) { ["shift"] = shiftStr }, opts);
        }

        if (normAlg == "EUCLIDESAFFINE")
        {
            Dictionary<string, string>? opts = null;
            if (pubParams.TryGetValue("modulus", out var modVal) && !string.IsNullOrWhiteSpace(modVal))
                opts = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase) { ["modulus"] = modVal.Trim() };

            if (trimmed.StartsWith('{'))
            {
                try
                {
                    using var doc = JsonDocument.Parse(trimmed);
                    if (KeyInputParser.TryGetJsonInt(doc.RootElement, out int aJson, "a") &&
                        KeyInputParser.TryGetJsonInt(doc.RootElement, out int bJson, "b"))
                    {
                        return (new Dictionary<string, string>(StringComparer.Ordinal)
                        {
                            ["a"] = aJson.ToString(CultureInfo.InvariantCulture),
                            ["b"] = bJson.ToString(CultureInfo.InvariantCulture)
                        }, opts);
                    }
                }
                catch { }
            }

            var parts = trimmed.Split(new[] { ',', ';', ':', ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length >= 2)
            {
                return (new Dictionary<string, string>(StringComparer.Ordinal)
                {
                    ["a"] = parts[0].Trim(),
                    ["b"] = parts[1].Trim()
                }, opts);
            }

            if (KeyInputParser.TryDecodeBase64OrHex(trimmed, out byte[] raw) && raw.Length >= 2)
            {
                return (new Dictionary<string, string>(StringComparer.Ordinal)
                {
                    ["a"] = raw[0].ToString(CultureInfo.InvariantCulture),
                    ["b"] = raw[1].ToString(CultureInfo.InvariantCulture)
                }, opts);
            }

            return (new Dictionary<string, string>(StringComparer.Ordinal) { ["key"] = trimmed }, opts);
        }

        if (normAlg == "FISHERYATES")
            return (new Dictionary<string, string>(StringComparer.Ordinal) { ["seed"] = trimmed }, null);

        if (normAlg == "LORENZSZ40")
            return (new Dictionary<string, string>(StringComparer.Ordinal) { ["wheelStarts"] = trimmed }, null);

        if (normAlg == "LSBSTEGO")
            return (new Dictionary<string, string>(StringComparer.Ordinal) { ["password"] = trimmed }, null);

        if (normAlg is "AESGCM" or "DES" or "TRIPLEDES" or "CHACHA20")
        {
            byte[] symBytes = ResolveRawSymmetricSecretBytesForV2(normAlg, trimmed);
            string symB64 = Convert.ToBase64String(symBytes);
            CryptographicOperations.ZeroMemory(symBytes);
            return (new Dictionary<string, string>(StringComparer.Ordinal) { ["key"] = symB64 }, null);
        }

        return (new Dictionary<string, string>(StringComparer.Ordinal) { ["key"] = trimmed }, null);
    }

    public static string MergeLocalOptionsIntoPubParams(string pubJson, Dictionary<string, string>? modalOptions)
    {
        if (modalOptions == null || modalOptions.Count == 0)
            return pubJson;

        try
        {
            var dict = V2PacketZipService.ParseFlatPublicParameters(pubJson);
            bool changed = false;
            foreach (var kv in modalOptions)
            {
                if (!dict.ContainsKey(kv.Key) && !string.IsNullOrWhiteSpace(kv.Value))
                {
                    dict[kv.Key] = kv.Value;
                    changed = true;
                }
            }
            return changed ? JsonSerializer.Serialize(dict) : pubJson;
        }
        catch
        {
            return pubJson;
        }
    }

    private static byte[] ResolveRawSymmetricSecretBytesForV2(string algCode, string secretBase64OrPassphrase)
    {
        if (KeyInputParser.TryDecodeFlexibleBase64(secretBase64OrPassphrase.Trim(), out byte[] decoded))
        {
            if (algCode == "AESGCM" && decoded.Length is 16 or 32) return decoded;
            if (algCode == "DES" && decoded.Length == 8) return decoded;
            if (algCode == "TRIPLEDES" && decoded.Length is 16 or 24) return decoded;
            if (algCode == "CHACHA20" && decoded.Length == 32) return decoded;
        }

        if (KeyInputParser.TryDecodeHex(secretBase64OrPassphrase.Trim(), out byte[] hexBytes))
        {
            if (algCode == "AESGCM" && hexBytes.Length is 16 or 32) return hexBytes;
            if (algCode == "DES" && hexBytes.Length == 8) return hexBytes;
            if (algCode == "TRIPLEDES" && hexBytes.Length is 16 or 24) return hexBytes;
            if (algCode == "CHACHA20" && hexBytes.Length == 32) return hexBytes;
        }

        byte[] utf8 = Encoding.UTF8.GetBytes(secretBase64OrPassphrase);
        return algCode switch
        {
            "AESGCM" => SHA256.HashData(utf8),
            "DES" => SHA256.HashData(utf8)[..8],
            "TRIPLEDES" => SHA256.HashData(utf8)[..24],
            "CHACHA20" => SHA256.HashData(utf8),
            _ => utf8
        };
    }

    public static string DetectLikelyExtension(byte[] data)
    {
        if (data.Length >= 4)
        {
            if (data[0] == 0x25 && data[1] == 0x50 && data[2] == 0x44 && data[3] == 0x46) return ".pdf";
            if (data[0] == 0x50 && data[1] == 0x4B && data[2] == 0x03 && data[3] == 0x04) return ".zip";
            if (data[0] == 0x89 && data[1] == 0x50 && data[2] == 0x4E && data[3] == 0x47) return ".png";
            if (data[0] == 0xFF && data[1] == 0xD8 && data[2] == 0xFF) return ".jpg";
        }
        if (data.Length >= 12 &&
            data[4] == 0x66 && data[5] == 0x74 && data[6] == 0x79 && data[7] == 0x70)
            return ".mp4";

        bool looksUtf8Text = !data.Take(Math.Min(data.Length, 256)).Any(b => b == 0);
        return looksUtf8Text ? ".txt" : ".bin";
    }
}
