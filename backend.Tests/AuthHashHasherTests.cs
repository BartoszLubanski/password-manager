using PasswordManager.Api.Security;
using Xunit;

namespace PasswordManager.Tests;

public class AuthHashHasherTests
{
    private const string ClientHash = "b3d1f0a9c8e7...client-side-argon2id-output";

    [Fact]
    public void Verify_SucceedsForCorrectHash()
    {
        var stored = AuthHashHasher.Hash(ClientHash);

        Assert.True(AuthHashHasher.Verify(ClientHash, stored));
    }

    [Fact]
    public void Verify_FailsForWrongHash()
    {
        var stored = AuthHashHasher.Hash(ClientHash);

        Assert.False(AuthHashHasher.Verify("some-other-client-hash", stored));
    }

    [Fact]
    public void Hash_UsesRandomSalt_SoOutputDiffersEachTime()
    {
        var first = AuthHashHasher.Hash(ClientHash);
        var second = AuthHashHasher.Hash(ClientHash);

        Assert.NotEqual(first, second);
        // ...but both still verify against the same input.
        Assert.True(AuthHashHasher.Verify(ClientHash, first));
        Assert.True(AuthHashHasher.Verify(ClientHash, second));
    }

    [Fact]
    public void Hash_ProducesSelfDescribingFormat()
    {
        var stored = AuthHashHasher.Hash(ClientHash);
        var parts = stored.Split('$');

        Assert.Equal(4, parts.Length);
        Assert.Equal("pbkdf2_sha256", parts[0]);
        Assert.Equal("100000", parts[1]);
    }

    [Theory]
    [InlineData("")]
    [InlineData("not-a-valid-format")]
    [InlineData("pbkdf2_sha256$100000$only-three-parts")]
    [InlineData("pbkdf2_sha256$notanumber$c2FsdA==$aGFzaA==")]
    [InlineData("bcrypt$100000$c2FsdA==$aGFzaA==")]
    [InlineData("pbkdf2_sha256$100000$not-base64!$aGFzaA==")]
    public void Verify_ReturnsFalse_ForMalformedStoredValue(string stored)
    {
        Assert.False(AuthHashHasher.Verify(ClientHash, stored));
    }

    [Fact]
    public void DummyHash_IsWellFormed_AndDoesNotVerifyRealInput()
    {
        // Used by /login to spend equal CPU time on non-existent accounts.
        Assert.StartsWith("pbkdf2_sha256$", AuthHashHasher.DummyHash);
        Assert.False(AuthHashHasher.Verify(ClientHash, AuthHashHasher.DummyHash));
    }
}
