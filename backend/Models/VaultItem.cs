namespace PasswordManager.Api.Models;

public class VaultItem
{
    public Guid Id { get; set; }
    public Guid UserId { get; set; }
    public string EncryptedData { get; set; } = string.Empty;
    public string Iv { get; set; } = string.Empty;
    public DateTime CreatedAt { get; set; }
    public DateTime UpdatedAt { get; set; }
}