using Microsoft.EntityFrameworkCore;
using PasswordManager.Api.Data;
using PasswordManager.Api.Models;
using Xunit;
using System.Security.Cryptography;
using System.Text;

namespace PasswordManager.Tests;

public class UserRepositoryTests
{
    // Creates a fresh, isolated in-memory database for each test,
    // so tests don't interfere with each other.
    private static AppDbContext CreateInMemoryContext()
    {
        var options = new DbContextOptionsBuilder<AppDbContext>()
            .UseInMemoryDatabase(databaseName: Guid.NewGuid().ToString())
            .Options;

        return new AppDbContext(options);
    }

    [Fact]
    public async Task FindByEmail_ReturnsNull_WhenUserDoesNotExist()
    {
        using var db = CreateInMemoryContext();

        var result = await db.Users.FirstOrDefaultAsync(u => u.Email == "nobody@example.com");

        Assert.Null(result);
    }

    [Fact]
    public async Task FindByEmail_ReturnsUser_WhenEmailExists()
    {
        using var db = CreateInMemoryContext();

        var user = new User
        {
            Id = Guid.NewGuid(),
            Email = "existing@example.com",
            AuthHash = "some-hash",
            EncryptedSymmetricKey = "some-key:some-iv",
            CreatedAt = DateTime.UtcNow
        };
        db.Users.Add(user);
        await db.SaveChangesAsync();

        var result = await db.Users.FirstOrDefaultAsync(u => u.Email == "existing@example.com");

        Assert.NotNull(result);
        Assert.Equal("existing@example.com", result.Email);
    }

    [Fact]
    public async Task AuthHashComparison_FailsForWrongHash()
    {
        using var db = CreateInMemoryContext();

        var user = new User
        {
            Id = Guid.NewGuid(),
            Email = "test@example.com",
            AuthHash = "correct-hash",
            EncryptedSymmetricKey = "key:iv",
            CreatedAt = DateTime.UtcNow
        };
        db.Users.Add(user);
        await db.SaveChangesAsync();

        var foundUser = await db.Users.FirstOrDefaultAsync(u => u.Email == "test@example.com");

        // This mirrors the check in the /login endpoint: user exists,
        // but the provided AuthHash doesn't match the stored one.
        var isAuthorized = foundUser is not null && CryptographicOperations.FixedTimeEquals(
            Encoding.UTF8.GetBytes(foundUser.AuthHash),
            Encoding.UTF8.GetBytes("wrong-hash"));

        Assert.False(isAuthorized);
    }
}