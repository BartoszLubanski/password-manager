namespace PasswordManager.Api.Models;

public class User
{
    public Guid Id { get; set; }
    public string Email { get; set; } = string.Empty;
    public string AuthHash { get; set; } = string.Empty;
    public string EncryptedSymmetricKey { get; set; } = string.Empty;
    public DateTime CreatedAt { get; set; }
}