using System.Buffers.Binary;
using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace ModuloCrypto.Security.Strategies;

/// <summary>8. CAESAR — Cifrado César</summary>
public sealed class CaesarStrategy : ICryptoStrategy
{
    public CryptoAlgorithmInfo Info { get; } = new()
    {
        Code = "CAESAR",
        DisplayName = "Cifrado César",
        Category = "Clásico Sustitución",
        Description = "Desplazamiento modular César sobre espacio de bytes (mod 256) o alfabeto A-Z (mod 26)."
    };

    public CryptoOperationResult Encrypt(byte[] plainBytes, string? optionalPassphrase = null)
    {
        ParseCaesarInput(optionalPassphrase, null, isEncrypt: true, out int rawShift, out string alphabet);

        bool isAz = string.Equals(alphabet, "A-Z", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(alphabet, "AZ", StringComparison.OrdinalIgnoreCase);
        string normAlphabet = isAz ? "A-Z" : "BYTE";

        byte[] cipher = new byte[plainBytes.Length];
        int effectiveShift;
        if (isAz)
        {
            effectiveShift = ((rawShift % 26) + 26) % 26;
            for (int i = 0; i < plainBytes.Length; i++)
            {
                byte b = plainBytes[i];
                if (b is >= (byte)'A' and <= (byte)'Z')
                    cipher[i] = (byte)('A' + ((b - 'A' + effectiveShift) % 26));
                else if (b is >= (byte)'a' and <= (byte)'z')
                    cipher[i] = (byte)('a' + ((b - 'a' + effectiveShift) % 26));
                else
                    cipher[i] = b;
            }
        }
        else
        {
            effectiveShift = ((rawShift % 256) + 256) % 256;
            for (int i = 0; i < plainBytes.Length; i++)
                cipher[i] = (byte)((plainBytes[i] + effectiveShift) & 0xFF);
        }

        var pubDict = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["alphabet"] = normAlphabet
        };

        return new CryptoOperationResult
        {
            AlgorithmCode = Info.Code,
            OutputBytes = cipher,
            SecretKeyBase64 = rawShift.ToString(CultureInfo.InvariantCulture),
            PublicParametersJson = JsonSerializer.Serialize(pubDict),
            Summary = $"Cifrado César aplicado (shift={rawShift}, alphabet={normAlphabet}, {cipher.Length} bytes)."
        };
    }

    public CryptoOperationResult Decrypt(byte[] cipherBytes, string secretKeyBase64, string publicParametersJson)
    {
        ParseCaesarInput(secretKeyBase64, publicParametersJson, isEncrypt: false, out int rawShift, out string alphabet);

        bool isAz = string.Equals(alphabet, "A-Z", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(alphabet, "AZ", StringComparison.OrdinalIgnoreCase);

        byte[] plain = new byte[cipherBytes.Length];
        if (isAz)
        {
            int s = ((rawShift % 26) + 26) % 26;
            for (int i = 0; i < cipherBytes.Length; i++)
            {
                byte b = cipherBytes[i];
                if (b is >= (byte)'A' and <= (byte)'Z')
                    plain[i] = (byte)('A' + ((b - 'A' - s + 26) % 26));
                else if (b is >= (byte)'a' and <= (byte)'z')
                    plain[i] = (byte)('a' + ((b - 'a' - s + 26) % 26));
                else
                    plain[i] = b;
            }
        }
        else
        {
            int shift = ((rawShift % 256) + 256) % 256;
            for (int i = 0; i < cipherBytes.Length; i++)
                plain[i] = (byte)((cipherBytes[i] - shift + 256) & 0xFF);
        }

        return new CryptoOperationResult
        {
            AlgorithmCode = Info.Code,
            OutputBytes = plain,
            SecretKeyBase64 = rawShift.ToString(CultureInfo.InvariantCulture),
            PublicParametersJson = publicParametersJson,
            Summary = $"Cifrado César descifrado (shift={rawShift}, {plain.Length} bytes, {alphabet})."
        };
    }

    private static void ParseCaesarInput(
        string? rawInput,
        string? publicParametersJson,
        bool isEncrypt,
        out int shift,
        out string alphabet)
    {
        alphabet = "BYTE";
        if (!string.IsNullOrWhiteSpace(publicParametersJson))
        {
            try
            {
                using var doc = JsonDocument.Parse(publicParametersJson);
                if (KeyInputParser.TryGetJsonString(doc.RootElement, out string parsedAlphabet, "alphabet", "space", "mode") &&
                    !string.IsNullOrWhiteSpace(parsedAlphabet))
                {
                    alphabet = parsedAlphabet.Trim().Contains("A-Z", StringComparison.OrdinalIgnoreCase) ||
                               string.Equals(parsedAlphabet.Trim(), "AZ", StringComparison.OrdinalIgnoreCase)
                        ? "A-Z"
                        : "BYTE";
                }
            }
            catch { }
        }

        string cleaned = SymmetricKeyHelper.SanitizeSecretInput(rawInput);
        if (string.IsNullOrWhiteSpace(cleaned))
        {
            if (isEncrypt)
            {
                shift = 3;
                return;
            }
            throw new CryptographicException("Llave César vacía: ingresa un desplazamiento entero (ej. 3).");
        }

        if (cleaned.StartsWith('{'))
        {
            try
            {
                using var doc = JsonDocument.Parse(cleaned);
                if (KeyInputParser.TryGetJsonString(doc.RootElement, out string jsonAlphabet, "alphabet", "space", "mode") &&
                    !string.IsNullOrWhiteSpace(jsonAlphabet))
                {
                    alphabet = jsonAlphabet.Trim().Contains("A-Z", StringComparison.OrdinalIgnoreCase) ||
                               string.Equals(jsonAlphabet.Trim(), "AZ", StringComparison.OrdinalIgnoreCase)
                        ? "A-Z"
                        : "BYTE";
                }
                if (KeyInputParser.TryGetJsonInt(doc.RootElement, out shift, "shift", "key", "b", "offset"))
                    return;
            }
            catch { }
        }

        // Soporte "3,A-Z" o "3:BYTE"
        var parts = cleaned.Split(new[] { ',', ';', ':' }, StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length >= 2 && int.TryParse(parts[0].Trim(), NumberStyles.Integer, CultureInfo.InvariantCulture, out int parsedFirst))
        {
            shift = parsedFirst;
            string p1 = parts[1].Trim();
            if (p1.Contains("A-Z", StringComparison.OrdinalIgnoreCase) || string.Equals(p1, "AZ", StringComparison.OrdinalIgnoreCase))
                alphabet = "A-Z";
            else if (p1.Contains("BYTE", StringComparison.OrdinalIgnoreCase) || p1 == "256")
                alphabet = "BYTE";
            return;
        }

        if (int.TryParse(cleaned, NumberStyles.Integer, CultureInfo.InvariantCulture, out shift))
            return;

        if (KeyInputParser.TryParseIntegerKey(cleaned, out shift))
            return;

        if (isEncrypt)
        {
            byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(cleaned));
            shift = (hash[0] % 25) + 1;
            return;
        }

        throw new CryptographicException("Llave César inválida: se esperaba un desplazamiento entero (ej. 3) o Base64 de 1/4 bytes.");
    }
}

/// <summary>9. VIGENERE — Cifrado Vigenère</summary>
public sealed class VigenereStrategy : ICryptoStrategy
{
    public CryptoAlgorithmInfo Info { get; } = new()
    {
        Code = "VIGENERE",
        DisplayName = "Cifrado Vigenère",
        Category = "Clásico Polialfabético",
        Description = "Sustitución polialfabética Vigenère sobre bytes (mod 256) o alfabeto A-Z (mod 26)."
    };

    public CryptoOperationResult Encrypt(byte[] plainBytes, string? optionalPassphrase = null)
    {
        string cleaned = SymmetricKeyHelper.SanitizeSecretInput(optionalPassphrase);
        string alphabet = "BYTE";
        string keyText = cleaned;

        if (cleaned.StartsWith('{'))
        {
            try
            {
                using var doc = JsonDocument.Parse(cleaned);
                if (KeyInputParser.TryGetJsonString(doc.RootElement, out string parsedAlg, "alphabet", "space", "mode") &&
                    !string.IsNullOrWhiteSpace(parsedAlg))
                {
                    alphabet = parsedAlg.Trim().Contains("A-Z", StringComparison.OrdinalIgnoreCase) ||
                               string.Equals(parsedAlg.Trim(), "AZ", StringComparison.OrdinalIgnoreCase)
                        ? "A-Z"
                        : "BYTE";
                }
                if (KeyInputParser.TryGetJsonString(doc.RootElement, out string kVal, "key", "passphrase", "keyword") &&
                    !string.IsNullOrWhiteSpace(kVal))
                {
                    keyText = kVal.Trim();
                }
            }
            catch { }
        }

        if (string.IsNullOrWhiteSpace(keyText))
        {
            char[] letters = new char[12];
            for (int i = 0; i < letters.Length; i++)
                letters[i] = (char)('A' + RandomNumberGenerator.GetInt32(0, 26));
            keyText = new string(letters);
        }

        byte[] keyBytes = Encoding.UTF8.GetBytes(keyText);
        byte[] cipher = new byte[plainBytes.Length];

        if (string.Equals(alphabet, "A-Z", StringComparison.OrdinalIgnoreCase))
        {
            var shifts = ExtractAzShifts(keyBytes);
            int kIdx = 0;
            for (int i = 0; i < plainBytes.Length; i++)
            {
                byte b = plainBytes[i];
                if (b is >= (byte)'A' and <= (byte)'Z')
                {
                    int s = shifts[kIdx++ % shifts.Count];
                    cipher[i] = (byte)('A' + ((b - 'A' + s) % 26));
                }
                else if (b is >= (byte)'a' and <= (byte)'z')
                {
                    int s = shifts[kIdx++ % shifts.Count];
                    cipher[i] = (byte)('a' + ((b - 'a' + s) % 26));
                }
                else
                {
                    cipher[i] = b;
                }
            }
        }
        else
        {
            for (int i = 0; i < plainBytes.Length; i++)
                cipher[i] = (byte)((plainBytes[i] + keyBytes[i % keyBytes.Length]) & 0xFF);
        }

        var pubDict = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["alphabet"] = alphabet
        };

        return new CryptoOperationResult
        {
            AlgorithmCode = Info.Code,
            OutputBytes = cipher,
            SecretKeyBase64 = keyText,
            PublicParametersJson = JsonSerializer.Serialize(pubDict),
            Summary = $"Vigenère cifrado (llave '{keyText}', alphabet={alphabet}, {cipher.Length} bytes)."
        };
    }

    public CryptoOperationResult Decrypt(byte[] cipherBytes, string secretKeyBase64, string publicParametersJson)
    {
        string alphabet = "BYTE";
        int? keyLength = null;
        if (!string.IsNullOrWhiteSpace(publicParametersJson))
        {
            try
            {
                using var doc = JsonDocument.Parse(publicParametersJson);
                if (KeyInputParser.TryGetJsonString(doc.RootElement, out string parsedAlphabet, "alphabet", "space", "mode"))
                    alphabet = parsedAlphabet.Trim();
                if (KeyInputParser.TryGetJsonInt(doc.RootElement, out int kl, "keyLength"))
                {
                    if (kl > 0) keyLength = kl;
                }
            }
            catch { }
        }

        string trimmed = SymmetricKeyHelper.SanitizeSecretInput(secretKeyBase64);
        if (trimmed.StartsWith('{'))
        {
            try
            {
                using var doc = JsonDocument.Parse(trimmed);
                if (KeyInputParser.TryGetJsonString(doc.RootElement, out string parsedAlg, "alphabet", "space", "mode") &&
                    !string.IsNullOrWhiteSpace(parsedAlg))
                {
                    alphabet = parsedAlg.Trim();
                }
                if (KeyInputParser.TryGetJsonString(doc.RootElement, out string kVal, "key", "passphrase", "keyword") &&
                    !string.IsNullOrWhiteSpace(kVal))
                {
                    trimmed = kVal.Trim();
                }
            }
            catch { }
        }

        byte[] plain = new byte[cipherBytes.Length];
        if (string.Equals(alphabet, "A-Z", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(alphabet, "AZ", StringComparison.OrdinalIgnoreCase))
        {
            byte[] keySource = KeyInputParser.HasExplicitBase64Markers(trimmed) &&
                               KeyInputParser.TryDecodeBase64Strict(trimmed, out var decodedAz)
                ? decodedAz
                : Encoding.UTF8.GetBytes(trimmed);

            var shifts = ExtractAzShifts(keySource);

            int kIdx = 0;
            for (int i = 0; i < cipherBytes.Length; i++)
            {
                byte b = cipherBytes[i];
                if (b is >= (byte)'A' and <= (byte)'Z')
                {
                    int s = shifts[kIdx % shifts.Count];
                    kIdx++;
                    plain[i] = (byte)('A' + ((b - 'A' - s + 26) % 26));
                }
                else if (b is >= (byte)'a' and <= (byte)'z')
                {
                    int s = shifts[kIdx % shifts.Count];
                    kIdx++;
                    plain[i] = (byte)('a' + ((b - 'a' - s + 26) % 26));
                }
                else
                {
                    plain[i] = b;
                }
            }
        }
        else
        {
            byte[] key = KeyInputParser.ParseRawOrTextKey(
                trimmed,
                expectedBytes: keyLength,
                preferBase64WithoutPadding: keyLength.HasValue && keyLength.Value >= 16);

            if (key.Length == 0)
                throw new CryptographicException("Llave Vigenère vacía o inválida.");

            for (int i = 0; i < cipherBytes.Length; i++)
                plain[i] = (byte)((cipherBytes[i] - key[i % key.Length] + 256) & 0xFF);
        }

        return new CryptoOperationResult
        {
            AlgorithmCode = Info.Code,
            OutputBytes = plain,
            SecretKeyBase64 = trimmed,
            PublicParametersJson = publicParametersJson,
            Summary = $"Vigenère descifrado ({plain.Length} bytes, {alphabet})."
        };
    }

    private static List<int> ExtractAzShifts(byte[] keySource)
    {
        var shifts = new List<int>(keySource.Length);
        foreach (byte kb in keySource)
        {
            if (kb is >= (byte)'A' and <= (byte)'Z') shifts.Add(kb - 'A');
            else if (kb is >= (byte)'a' and <= (byte)'z') shifts.Add(kb - 'a');
        }

        if (shifts.Count == 0)
            throw new CryptographicException("Llave Vigenère inválida para alfabeto A-Z (debe contener al menos una letra A-Z).");

        return shifts;
    }
}

/// <summary>10. XORASM — XOR en Registro (simulación de operaciones de registro ROL/XOR)</summary>
public sealed class XorAsmStrategy : ICryptoStrategy
{
    public CryptoAlgorithmInfo Info { get; } = new()
    {
        Code = "XORASM",
        DisplayName = "XOR en Registro",
        Category = "Bajo Nivel / Registro",
        Description = "Flujo XOR con rotación de registros (ROL/ROR v2.0 y modo 64-bit x64)."
    };

    public CryptoOperationResult Encrypt(byte[] plainBytes, string? optionalPassphrase = null)
    {
        string cleaned = SymmetricKeyHelper.SanitizeSecretInput(optionalPassphrase);
        string rotation = "ROL";
        int rotationBits = 3;
        string keyText = cleaned;

        if (cleaned.StartsWith('{'))
        {
            try
            {
                using var doc = JsonDocument.Parse(cleaned);
                if (KeyInputParser.TryGetJsonString(doc.RootElement, out string rot, "rotation", "rotateDirection", "op") &&
                    !string.IsNullOrWhiteSpace(rot))
                {
                    rotation = rot.Trim().ToUpperInvariant();
                }
                if (KeyInputParser.TryGetJsonInt(doc.RootElement, out int rb, "rotationBits", "rotBits", "bits"))
                {
                    rotationBits = Math.Clamp(rb, 0, 7);
                }
                if (KeyInputParser.TryGetJsonString(doc.RootElement, out string kVal, "key", "passphrase") &&
                    !string.IsNullOrWhiteSpace(kVal))
                {
                    keyText = kVal.Trim();
                }
            }
            catch { }
        }

        if (string.IsNullOrWhiteSpace(keyText))
            keyText = Convert.ToHexString(RandomNumberGenerator.GetBytes(4)).ToLowerInvariant();

        byte[] key = KeyInputParser.ParseRawOrTextKey(keyText);
        if (key.Length == 0)
            key = Encoding.UTF8.GetBytes("clave123");

        int r = ((rotationBits % 8) + 8) % 8;
        byte[] output = new byte[plainBytes.Length];
        for (int i = 0; i < plainBytes.Length; i++)
        {
            byte x = (byte)(plainBytes[i] ^ key[i % key.Length]);
            output[i] = rotation switch
            {
                "ROL" when r > 0 => (byte)(((x << r) | (x >> (8 - r))) & 0xFF),
                "ROR" when r > 0 => (byte)(((x >> r) | (x << (8 - r))) & 0xFF),
                _ => x
            };
        }

        var pubDict = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["rotation"] = rotation,
            ["rotationBits"] = r.ToString(CultureInfo.InvariantCulture)
        };

        return new CryptoOperationResult
        {
            AlgorithmCode = Info.Code,
            OutputBytes = output,
            SecretKeyBase64 = keyText,
            PublicParametersJson = JsonSerializer.Serialize(pubDict),
            Summary = $"XORASM ({rotation} {r} bits) aplicado ({output.Length} bytes)."
        };
    }

    public CryptoOperationResult Decrypt(byte[] cipherBytes, string secretKeyBase64, string publicParametersJson)
    {
        JsonDocument? doc = null;
        try
        {
            if (!string.IsNullOrWhiteSpace(publicParametersJson))
                doc = JsonDocument.Parse(publicParametersJson);

            string cleanedKey = SymmetricKeyHelper.SanitizeSecretInput(secretKeyBase64);
            byte[] plain;
            if (doc != null &&
                KeyInputParser.TryGetJsonString(doc.RootElement, out string ivStr, "iv", "ivBase64", "nonce") &&
                !string.IsNullOrWhiteSpace(ivStr))
            {
                if (!KeyInputParser.TryDecodeBase64OrHex(ivStr, out byte[] iv) || iv.Length < 8)
                    throw new CryptographicException("IV de XORASM inválido o corrupto.");

                byte[] nativeKey;
                try
                {
                    nativeKey = KeyInputParser.ResolveFixedLengthKey(cleanedKey, 16, "XORASM");
                }
                catch
                {
                    nativeKey = SHA256.HashData(Encoding.UTF8.GetBytes(cleanedKey))[..16];
                }
                plain = Transform64Bit(cipherBytes, nativeKey, iv);
            }
            else
            {
                string rotation = "NONE";
                int rotationBits = 0;
                int? expectedKeyLen = null;

                if (doc != null)
                {
                    if (KeyInputParser.TryGetJsonString(doc.RootElement, out string rot, "rotation", "rotateDirection", "op"))
                        rotation = rot.Trim().ToUpperInvariant();
                    if (KeyInputParser.TryGetJsonInt(doc.RootElement, out int rBits, "rotationBits", "rotBits", "bits"))
                        rotationBits = rBits;
                    if (KeyInputParser.TryGetJsonInt(doc.RootElement, out int kl, "keyLength"))
                        expectedKeyLen = kl > 0 ? kl : null;
                }

                if (cleanedKey.StartsWith('{'))
                {
                    try
                    {
                        using var keyDoc = JsonDocument.Parse(cleanedKey);
                        if (KeyInputParser.TryGetJsonString(keyDoc.RootElement, out string rot, "rotation"))
                            rotation = rot.Trim().ToUpperInvariant();
                        if (KeyInputParser.TryGetJsonInt(keyDoc.RootElement, out int rb, "rotationBits"))
                            rotationBits = rb;
                        if (KeyInputParser.TryGetJsonString(keyDoc.RootElement, out string kv, "key") && !string.IsNullOrWhiteSpace(kv))
                            cleanedKey = kv.Trim();
                    }
                    catch { }
                }

                byte[] key = KeyInputParser.ParseRawOrTextKey(cleanedKey, expectedBytes: expectedKeyLen);
                if (key.Length == 0)
                    throw new CryptographicException("Llave XORASM vacía o inválida.");

                int r = ((rotationBits % 8) + 8) % 8;
                plain = new byte[cipherBytes.Length];
                for (int i = 0; i < cipherBytes.Length; i++)
                {
                    byte b = cipherBytes[i];
                    byte unrotated = rotation switch
                    {
                        "ROL" when r > 0 => (byte)(((b >> r) | (b << (8 - r))) & 0xFF),
                        "ROR" when r > 0 => (byte)(((b << r) | (b >> (8 - r))) & 0xFF),
                        _ => b
                    };
                    plain[i] = (byte)(unrotated ^ key[i % key.Length]);
                }
            }

            return new CryptoOperationResult
            {
                AlgorithmCode = Info.Code,
                OutputBytes = plain,
                SecretKeyBase64 = cleanedKey,
                PublicParametersJson = publicParametersJson,
                Summary = $"XORASM revertido con éxito ({plain.Length} bytes)."
            };
        }
        finally
        {
            doc?.Dispose();
        }
    }

    private static byte[] Transform64Bit(byte[] data, byte[] key, byte[] iv)
    {
        ulong rax = BinaryPrimitives.ReadUInt64LittleEndian(key.AsSpan(0, 8));
        ulong rbx = BinaryPrimitives.ReadUInt64LittleEndian(key.AsSpan(8, 8));
        ulong rcx = BinaryPrimitives.ReadUInt64LittleEndian(iv);
        byte[] result = new byte[data.Length];

        for (int i = 0; i < data.Length; i++)
        {
            rax = ((rax << 7) | (rax >> 57)) ^ rbx;
            rcx = ((rcx << 13) | (rcx >> 51)) + 0x9E3779B97F4A7C15UL;
            byte mask = (byte)((rax ^ rcx) & 0xFF);
            result[i] = (byte)(data[i] ^ mask);
        }
        return result;
    }
}

/// <summary>12. EUCLIDESAFFINE — Euclides Extendido / Afín</summary>
public sealed class EuclidesAffineStrategy : ICryptoStrategy
{
    public CryptoAlgorithmInfo Info { get; } = new()
    {
        Code = "EUCLIDESAFFINE",
        DisplayName = "Euclides Extendido / Afín",
        Category = "Teoría de Números",
        Description = "Cifrado Afín E(x)=(ax+b) mod m (256 o 26) con inverso multiplicativo calculado vía Euclides Extendido."
    };

    public static int GreatestCommonDivisor(int a, int b)
    {
        a = Math.Abs(a);
        b = Math.Abs(b);
        while (b != 0)
        {
            int t = b;
            b = a % b;
            a = t;
        }
        return a;
    }

    public static bool IsCoprime(int a, int modulus)
    {
        if (modulus <= 1) return false;
        int normA = ((a % modulus) + modulus) % modulus;
        return normA > 0 && GreatestCommonDivisor(normA, modulus) == 1;
    }

    public CryptoOperationResult Encrypt(byte[] plainBytes, string? optionalPassphrase = null)
    {
        if (!TryParseAffineParameters(optionalPassphrase, publicParametersJson: null, isEncrypt: true, out int a, out int b, out int modulus))
            throw new CryptographicException("EUCLIDESAFFINE requiere los secretos a (multiplicador) y b (desplazamiento), enteros, y el módulo 256 o 26 (ej. \"5,8,256\").");
        EnsureCoprime(a, modulus);

        a = ((a % modulus) + modulus) % modulus;
        b = ((b % modulus) + modulus) % modulus;
        int aInv = ModInverse(a, modulus);

        byte[] cipher = new byte[plainBytes.Length];
        if (modulus == 26)
        {
            for (int i = 0; i < plainBytes.Length; i++)
            {
                byte ch = plainBytes[i];
                if (ch is >= (byte)'A' and <= (byte)'Z')
                    cipher[i] = (byte)('A' + ((a * (ch - 'A') + b) % 26));
                else if (ch is >= (byte)'a' and <= (byte)'z')
                    cipher[i] = (byte)('a' + ((a * (ch - 'a') + b) % 26));
                else
                    cipher[i] = ch;
            }
        }
        else
        {
            for (int i = 0; i < plainBytes.Length; i++)
                cipher[i] = (byte)(((a * plainBytes[i]) + b) % modulus);
        }

        // Guardar en publicParameters estrictamente { "modulus": "256" } (o "26"), sin exponer jamás 'a' ni 'b'
        var pubDict = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["modulus"] = modulus.ToString(CultureInfo.InvariantCulture)
        };

        var secretDict = new Dictionary<string, string>(StringComparer.Ordinal)
        {
            ["a"] = a.ToString(CultureInfo.InvariantCulture),
            ["b"] = b.ToString(CultureInfo.InvariantCulture)
        };

        return new CryptoOperationResult
        {
            AlgorithmCode = Info.Code,
            OutputBytes = cipher,
            SecretKeyBase64 = JsonSerializer.Serialize(secretDict),
            PublicParametersJson = JsonSerializer.Serialize(pubDict),
            Summary = $"Afín (a={a}, b={b}, a^-1={aInv}, mod {modulus})"
        };
    }

    public CryptoOperationResult Decrypt(byte[] cipherBytes, string secretKeyBase64, string publicParametersJson)
    {
        if (!TryParseAffineParameters(secretKeyBase64, publicParametersJson, isEncrypt: false, out int a, out int b, out int modulus))
            throw new CryptographicException("EUCLIDESAFFINE requiere los secretos a (multiplicador) y b (desplazamiento), enteros: \"a,b\" o JSON {\"a\":\"5\",\"b\":\"8\"}. El módulo sale de publicParameters.");
        EnsureCoprime(a, modulus);

        a = ((a % modulus) + modulus) % modulus;
        b = ((b % modulus) + modulus) % modulus;
        int aInv = ModInverse(a, modulus);

        byte[] plain = new byte[cipherBytes.Length];
        if (modulus == 26)
        {
            for (int i = 0; i < cipherBytes.Length; i++)
            {
                byte ch = cipherBytes[i];
                if (ch is >= (byte)'A' and <= (byte)'Z')
                    plain[i] = (byte)('A' + ((aInv * (((ch - 'A') - b + 26) % 26)) % 26));
                else if (ch is >= (byte)'a' and <= (byte)'z')
                    plain[i] = (byte)('a' + ((aInv * (((ch - 'a') - b + 26) % 26)) % 26));
                else
                    plain[i] = ch;
            }
        }
        else
        {
            for (int i = 0; i < cipherBytes.Length; i++)
                plain[i] = (byte)((aInv * (((cipherBytes[i] - b) % modulus + modulus) % modulus)) % modulus);
        }

        return new CryptoOperationResult
        {
            AlgorithmCode = Info.Code,
            OutputBytes = plain,
            SecretKeyBase64 = JsonSerializer.Serialize(new Dictionary<string, string>(StringComparer.Ordinal)
            {
                ["a"] = a.ToString(CultureInfo.InvariantCulture),
                ["b"] = b.ToString(CultureInfo.InvariantCulture)
            }),
            PublicParametersJson = publicParametersJson,
            Summary = $"Afín (a={a}, b={b}, a^-1={aInv}, mod {modulus})"
        };
    }

    /// <summary>
    /// Lee a (multiplicador), b (desplazamiento) y el módulo (256 o 26), igual que el nodo EQ06:
    /// a y b son secretos obligatorios (no hay valores por omisión) y el módulo es público (publicParameters.modulus).
    /// Formatos aceptados: JSON {"a":"5","b":"8"} (con "modulus" opcional), "a,b", "a,b,m" o Base64/Hex de 2-3 bytes [a, b].
    /// </summary>
    public static bool TryParseAffineParameters(
        string? input,
        string? publicParametersJson,
        bool isEncrypt,
        out int a,
        out int b,
        out int modulus)
    {
        a = 0;
        b = 0;
        modulus = 256;

        if (!string.IsNullOrWhiteSpace(publicParametersJson))
        {
            try
            {
                using var pubDoc = JsonDocument.Parse(publicParametersJson);
                if (KeyInputParser.TryGetJsonInt(pubDoc.RootElement, out int parsedMod, "modulus", "m", "opt.modulus") &&
                    parsedMod is 26 or 256)
                {
                    modulus = parsedMod;
                }
            }
            catch { }
        }

        string trimmed = SymmetricKeyHelper.SanitizeSecretInput(input);
        if (string.IsNullOrWhiteSpace(trimmed))
            return false;

        // 1. JSON: {"a":"5","b":"8","modulus":"256"} o {"a":5,"b":8} (secretos del estándar: a y b)
        if (trimmed.StartsWith('{'))
        {
            try
            {
                using var doc = JsonDocument.Parse(trimmed);
                if (KeyInputParser.TryGetJsonInt(doc.RootElement, out int jsonMod, "modulus", "m", "opt.modulus") &&
                    jsonMod is 26 or 256)
                {
                    modulus = jsonMod;
                }

                if (KeyInputParser.TryGetJsonInt(doc.RootElement, out int jsonA, "a", "multiplier") &&
                    KeyInputParser.TryGetJsonInt(doc.RootElement, out int jsonB, "b", "shift", "offset"))
                {
                    a = jsonA;
                    b = jsonB;
                    return true;
                }
            }
            catch { }
            return false;
        }

        // 2. Texto con separador: "5,8", "5:8", "5 8" o "5,8,26" (a, b y módulo opcional)
        var parts = trimmed.Split(new[] { ',', ';', ':', ' ', '\t', '|', '/' }, StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length >= 2)
        {
            string p0 = parts[0].StartsWith("a=", StringComparison.OrdinalIgnoreCase) ? parts[0][2..] : parts[0];
            string p1 = parts[1].StartsWith("b=", StringComparison.OrdinalIgnoreCase) ? parts[1][2..] : parts[1];
            if (int.TryParse(p0, NumberStyles.Integer, CultureInfo.InvariantCulture, out int parsedA) &&
                int.TryParse(p1, NumberStyles.Integer, CultureInfo.InvariantCulture, out int parsedB))
            {
                a = parsedA;
                b = parsedB;
                if (parts.Length >= 3)
                {
                    string p2 = parts[2].StartsWith("m=", StringComparison.OrdinalIgnoreCase)
                        ? parts[2][2..]
                        : (parts[2].StartsWith("mod=", StringComparison.OrdinalIgnoreCase) ? parts[2][4..] : parts[2]);
                    if (int.TryParse(p2, NumberStyles.Integer, CultureInfo.InvariantCulture, out int parsedM) &&
                        parsedM is 26 or 256)
                    {
                        modulus = parsedM;
                    }
                }
                return true;
            }
            return false;
        }

        // 3. Retrocompatibilidad: Base64 o Hex de 2 o 3 bytes [a, b, (aInv)]
        if (!int.TryParse(trimmed, NumberStyles.Integer, CultureInfo.InvariantCulture, out _) &&
            KeyInputParser.TryDecodeBase64OrHex(trimmed, out byte[] raw) && raw.Length is 2 or 3)
        {
            a = raw[0];
            b = raw[1];
            return true;
        }

        // Un solo número o una frase NO alcanzan: el afín necesita a y b (como en el nodo EQ06).
        return false;
    }

    /// <summary>Misma regla que el nodo EQ06: a debe ser coprimo con el módulo (mcd(a, m) = 1).</summary>
    public static void EnsureCoprime(int a, int modulus)
    {
        if (!IsCoprime(a, modulus))
        {
            int norm = ((a % modulus) + modulus) % modulus;
            throw new CryptographicException(
                $"a={a} no es coprimo con {modulus} (mcd={GreatestCommonDivisor(norm, modulus)}); no tiene inverso. " +
                (modulus == 256 ? "Con módulo 256, a debe ser impar." : "Con módulo 26, a debe ser 1, 3, 5, 7, 9, 11, 15, 17, 19, 21, 23 o 25."));
        }
    }

    public static int ModInverse(int a, int m)
    {
        int t = 0, newT = 1;
        int r = m, newR = ((a % m) + m) % m;
        while (newR != 0)
        {
            int q = r / newR;
            (t, newT) = (newT, t - q * newT);
            (r, newR) = (newR, r - q * newR);
        }
        if (r != 1)
            throw new CryptographicException($"No existe inverso modular para a={a} mod {m} (gcd={r} != 1; 'a' debe ser coprimo con {m}).");
        if (t < 0) t += m;
        return t;
    }
}

/// <summary>14. FISHERYATES — Permutación Fisher-Yates</summary>
public sealed class FisherYatesStrategy : ICryptoStrategy
{
    public CryptoAlgorithmInfo Info { get; } = new()
    {
        Code = "FISHERYATES",
        DisplayName = "Permutación Fisher-Yates",
        Category = "Transposición",
        Description = "Transposición criptográfica Fisher-Yates determinista con semilla de 256 bits."
    };

    public CryptoOperationResult Encrypt(byte[] plainBytes, string? optionalPassphrase = null)
    {
        byte[] seed = SymmetricKeyHelper.ResolveStrictEmissionKey(optionalPassphrase, defaultRequiredBytes: 32);

        int[] perm = BuildPermutation(plainBytes.Length, seed);
        byte[] cipher = new byte[plainBytes.Length];
        for (int i = 0; i < plainBytes.Length; i++)
            cipher[i] = plainBytes[perm[i]];

        return new CryptoOperationResult
        {
            AlgorithmCode = Info.Code,
            OutputBytes = cipher,
            SecretKeyBase64 = Convert.ToBase64String(seed),
            PublicParametersJson = JsonSerializer.Serialize(new { length = plainBytes.Length, prng = "SHA256-CTR-FisherYates" }),
            Summary = $"Permutación Fisher-Yates aplicada ({cipher.Length} elementos)."
        };
    }

    public CryptoOperationResult Decrypt(byte[] cipherBytes, string secretKeyBase64, string publicParametersJson)
    {
        string cleaned = SymmetricKeyHelper.SanitizeSecretInput(secretKeyBase64);
        if (string.IsNullOrWhiteSpace(cleaned))
            throw new CryptographicException("Semilla Fisher-Yates vacía o inválida.");

        byte[] seed = SymmetricKeyHelper.ResolveStrictEmissionKey(cleaned, defaultRequiredBytes: 32);

        int[] perm = BuildPermutation(cipherBytes.Length, seed);
        byte[] plain = new byte[cipherBytes.Length];
        for (int i = 0; i < cipherBytes.Length; i++)
            plain[perm[i]] = cipherBytes[i];

        return new CryptoOperationResult
        {
            AlgorithmCode = Info.Code,
            OutputBytes = plain,
            SecretKeyBase64 = Convert.ToBase64String(seed),
            PublicParametersJson = publicParametersJson,
            Summary = $"Permutación inversa Fisher-Yates completada ({plain.Length} bytes)."
        };
    }

    private static int[] BuildPermutation(int n, byte[] seed)
    {
        int[] indices = new int[n];
        for (int i = 0; i < n; i++) indices[i] = i;

        uint counter = 0;
        byte[] buffer = Array.Empty<byte>();
        int bufPos = 0;

        uint NextUInt32()
        {
            if (bufPos + 4 > buffer.Length)
            {
                byte[] input = new byte[seed.Length + 4];
                Buffer.BlockCopy(seed, 0, input, 0, seed.Length);
                BinaryPrimitives.WriteUInt32LittleEndian(input.AsSpan(seed.Length), counter++);
                buffer = SHA256.HashData(input);
                bufPos = 0;
            }
            uint val = BinaryPrimitives.ReadUInt32LittleEndian(buffer.AsSpan(bufPos, 4));
            bufPos += 4;
            return val;
        }

        for (int i = n - 1; i > 0; i--)
        {
            int j = (int)(NextUInt32() % (uint)(i + 1));
            (indices[i], indices[j]) = (indices[j], indices[i]);
        }
        return indices;
    }
}

/// <summary>21. LORENZSZ40 — Cifrado Lorenz SZ40/42</summary>
public sealed class LorenzSz40Strategy : ICryptoStrategy
{
    // Longitudes históricas reales de los 12 rotores de la máquina Lorenz SZ40/42
    private static readonly int[] ChiLengths = { 41, 31, 29, 26, 23 };
    private static readonly int[] PsiLengths = { 43, 47, 51, 53, 59 };
    private const int Mu61Length = 61;
    private const int Mu37Length = 37;

    public CryptoAlgorithmInfo Info { get; } = new()
    {
        Code = "LORENZSZ40",
        DisplayName = "Cifrado Lorenz SZ40/42",
        Category = "Histórico Electromecánico",
        Description = "Simulación de máquina de flujo de 12 rotores Lorenz SZ40/42 (ruedas Chi, Psi y motores Mu61/Mu37)."
    };

    public CryptoOperationResult Encrypt(byte[] plainBytes, string? optionalPassphrase = null)
    {
        byte[] keySeed = SymmetricKeyHelper.ResolveStrictEmissionKey(optionalPassphrase, defaultRequiredBytes: 24);

        byte[] output = ApplyLorenzStream(plainBytes, keySeed);

        return new CryptoOperationResult
        {
            AlgorithmCode = Info.Code,
            OutputBytes = output,
            SecretKeyBase64 = Convert.ToBase64String(keySeed),
            PublicParametersJson = JsonSerializer.Serialize(new
            {
                wheels = 12,
                chi = ChiLengths,
                psi = PsiLengths,
                motors = new[] { Mu61Length, Mu37Length }
            }),
            Summary = $"Lorenz SZ40/42 flujo Vernam 12-rotores aplicado ({output.Length} bytes)."
        };
    }

    public CryptoOperationResult Decrypt(byte[] cipherBytes, string secretKeyBase64, string publicParametersJson)
    {
        string cleaned = SymmetricKeyHelper.SanitizeSecretInput(secretKeyBase64);
        if (string.IsNullOrWhiteSpace(cleaned))
            throw new CryptographicException("Semilla Lorenz SZ40/42 vacía o inválida.");

        byte[] keySeed = SymmetricKeyHelper.ResolveStrictEmissionKey(cleaned, defaultRequiredBytes: 24);

        byte[] plain = ApplyLorenzStream(cipherBytes, keySeed);

        return new CryptoOperationResult
        {
            AlgorithmCode = Info.Code,
            OutputBytes = plain,
            SecretKeyBase64 = Convert.ToBase64String(keySeed),
            PublicParametersJson = publicParametersJson,
            Summary = $"Lorenz SZ40/42 flujo revertido ({plain.Length} bytes)."
        };
    }

    private static byte[] ApplyLorenzStream(byte[] data, byte[] seed)
    {
        // Generar pines binarios de los 12 rotores a partir de la semilla
        byte[] expanded = SHA512.HashData(seed);
        bool[][] chi = BuildWheels(ChiLengths, expanded, 0);
        bool[][] psi = BuildWheels(PsiLengths, expanded, 17);
        bool[] mu61 = BuildWheel(Mu61Length, expanded, 37);
        bool[] mu37 = BuildWheel(Mu37Length, expanded, 49);

        int[] chiPos = new int[5];
        int[] psiPos = new int[5];
        for (int i = 0; i < 5; i++)
        {
            chiPos[i] = expanded[i] % ChiLengths[i];
            psiPos[i] = expanded[5 + i] % PsiLengths[i];
        }
        int mu61Pos = expanded[10] % Mu61Length;
        int mu37Pos = expanded[11] % Mu37Length;

        byte[] result = new byte[data.Length];
        for (int i = 0; i < data.Length; i++)
        {
            int keyByte = 0;
            // Generamos 8 bits combinando dos pasos Baudot (5-bit + 3-bit)
            for (int bit = 0; bit < 8; bit++)
            {
                int w = bit % 5;
                bool cBit = chi[w][chiPos[w]];
                bool pBit = psi[w][psiPos[w]];
                if (cBit ^ pBit)
                    keyByte |= (1 << bit);

                if (w == 4 || bit == 7)
                {
                    for (int k = 0; k < 5; k++)
                        chiPos[k] = (chiPos[k] + 1) % ChiLengths[k];

                    bool stepMu37 = mu61[mu61Pos];
                    mu61Pos = (mu61Pos + 1) % Mu61Length;

                    bool stepPsi = mu37[mu37Pos];
                    if (stepMu37)
                        mu37Pos = (mu37Pos + 1) % Mu37Length;

                    if (stepPsi)
                    {
                        for (int k = 0; k < 5; k++)
                            psiPos[k] = (psiPos[k] + 1) % PsiLengths[k];
                    }
                }
            }
            result[i] = (byte)(data[i] ^ keyByte);
        }
        return result;
    }

    private static bool[][] BuildWheels(int[] lengths, byte[] hash, int offset)
    {
        bool[][] wheels = new bool[lengths.Length][];
        for (int i = 0; i < lengths.Length; i++)
            wheels[i] = BuildWheel(lengths[i], hash, offset + i * 3);
        return wheels;
    }

    private static bool[] BuildWheel(int len, byte[] hash, int salt)
    {
        bool[] pins = new bool[len];
        for (int i = 0; i < len; i++)
        {
            byte b = hash[(i + salt) % hash.Length];
            pins[i] = ((b >> (i % 8)) & 1) == 1;
        }
        return pins;
    }
}
