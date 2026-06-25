namespace PasswordManager.Api.Models;

public class RegisterRequest
{
    public string Email { get; set; } = string.Empty;
    public string AuthHash { get; set; } = string.Empty;
    public string EncryptedSymmetricKey { get; set; } = string.Empty;
    public string Iv { get; set; } = string.Empty;
}