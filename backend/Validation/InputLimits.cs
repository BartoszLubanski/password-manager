using System.Text.RegularExpressions;

namespace PasswordManager.Api.Validation;

/// <summary>
/// Size and format limits for request payloads. Kept in one place so the
/// endpoints stay readable and the numbers are easy to review.
///
/// The client sends only hex-encoded, fixed-shape crypto material (Argon2id
/// output, AES-GCM ciphertext + IV), so the caps are generous multiples of the
/// expected sizes — enough to reject junk and oversized blobs without being
/// brittle if a parameter is tuned later.
/// </summary>
public static partial class InputLimits
{
    public const int MaxEmailLength = 254;            // RFC 5321
    public const int MaxAuthHashLength = 512;         // client sends 64 hex chars
    public const int MaxKeyMaterialLength = 1024;     // encrypted symmetric key, hex
    public const int MaxIvLength = 64;                // client sends 24 hex chars (12 bytes)
    public const int MaxEncryptedDataLength = 100_000; // whole encrypted vault record, hex

    [GeneratedRegex(@"^[^@\s]+@[^@\s]+\.[^@\s]+$")]
    private static partial Regex EmailRegex();

    public static bool IsValidEmail(string value) =>
        !string.IsNullOrWhiteSpace(value)
        && value.Length <= MaxEmailLength
        && EmailRegex().IsMatch(value);

    public static bool IsHex(string value)
    {
        if (string.IsNullOrEmpty(value))
        {
            return false;
        }

        foreach (var c in value)
        {
            var isHexDigit = c is >= '0' and <= '9' or >= 'a' and <= 'f' or >= 'A' and <= 'F';
            if (!isHexDigit)
            {
                return false;
            }
        }

        return true;
    }

    /// <summary>Non-empty, within <paramref name="maxLength"/>, and valid hex.</summary>
    public static bool IsBoundedHex(string value, int maxLength) =>
        !string.IsNullOrEmpty(value) && value.Length <= maxLength && IsHex(value);
}
