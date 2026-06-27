namespace PasswordManager.Api.Models;

public class CreateVaultItemRequest
{
    public string EncryptedData { get; set; } = string.Empty;
    public string Iv { get; set; } = string.Empty;
}