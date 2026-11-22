using System.Security.Cryptography;

namespace PasswordManager.Api.Security;

/// <summary>
/// Server-side hashing of the client-supplied authentication hash.
///
/// The value received from the client is a 256-bit Argon2id output, not the
/// password itself. It is still a deterministic function of the master password,
/// so an attacker holding a leaked hash can keep guessing passwords — but every
/// guess costs two Argon2id evaluations (master key, then auth hash) plus one
/// PBKDF2 pass, and the Argon2id work dominates. A second memory-hard function
/// would therefore add little here. A salted PBKDF2 pass is enough to ensure that
/// a database leak does not hand an attacker a value they can replay against
/// <c>/login</c>.
///
/// Stored format (self-describing, one text column):
/// <code>pbkdf2_sha256$&lt;iterations&gt;$&lt;salt_b64&gt;$&lt;hash_b64&gt;</code>
/// </summary>
public static class AuthHashHasher
{
    private const string Prefix = "pbkdf2_sha256";
    private const int SaltSize = 16;         // 128-bit salt
    private const int HashSize = 32;         // 256-bit derived key
    private const int Iterations = 100_000;  // cheap on purpose: input is already high-entropy
    private static readonly HashAlgorithmName Algorithm = HashAlgorithmName.SHA256;

    /// <summary>
    /// A well-formed hash of a random value. Used to spend the same CPU time on
    /// login attempts for non-existent accounts, so response timing does not
    /// reveal whether an e-mail is registered.
    /// </summary>
    public static readonly string DummyHash =
        Hash(Convert.ToHexString(RandomNumberGenerator.GetBytes(32)));

    /// <summary>Hashes a client auth hash for storage.</summary>
    public static string Hash(string clientAuthHash)
    {
        var salt = RandomNumberGenerator.GetBytes(SaltSize);
        var hash = Rfc2898DeriveBytes.Pbkdf2(clientAuthHash, salt, Iterations, Algorithm, HashSize);

        return string.Join('$',
            Prefix,
            Iterations,
            Convert.ToBase64String(salt),
            Convert.ToBase64String(hash));
    }

    /// <summary>
    /// Verifies a client auth hash against a stored value in constant time.
    /// Returns <c>false</c> for any malformed stored value.
    /// </summary>
    public static bool Verify(string clientAuthHash, string storedValue)
    {
        var parts = storedValue.Split('$');
        if (parts.Length != 4 || parts[0] != Prefix)
        {
            return false;
        }

        if (!int.TryParse(parts[1], out var iterations) || iterations <= 0)
        {
            return false;
        }

        byte[] salt;
        byte[] expectedHash;
        try
        {
            salt = Convert.FromBase64String(parts[2]);
            expectedHash = Convert.FromBase64String(parts[3]);
        }
        catch (FormatException)
        {
            return false;
        }

        var actualHash = Rfc2898DeriveBytes.Pbkdf2(
            clientAuthHash, salt, iterations, Algorithm, expectedHash.Length);

        return CryptographicOperations.FixedTimeEquals(actualHash, expectedHash);
    }
}
