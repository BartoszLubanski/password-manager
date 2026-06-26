namespace PasswordManager.Api.Models;

public class LoginRequest
{
    public string Email { get; set; } = string.Empty;
    public string AuthHash { get; set; } = string.Empty;
}