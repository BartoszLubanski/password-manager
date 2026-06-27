namespace PasswordManager.Api.Models;

public class UpdateVaultItemRequest
{
    public string EncryptedData { get; set; } = string.Empty;
    public string Iv { get; set; } = string.Empty;
}