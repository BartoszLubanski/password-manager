using PasswordManager.Api.Validation;
using Xunit;

namespace PasswordManager.Tests;

public class InputLimitsTests
{
    [Theory]
    [InlineData("user@example.com")]
    [InlineData("a.b-c+d@sub.example.co.uk")]
    public void IsValidEmail_AcceptsReasonableAddresses(string value)
    {
        Assert.True(InputLimits.IsValidEmail(value));
    }

    [Theory]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData("notanemail")]
    [InlineData("no@domain")]
    [InlineData("@example.com")]
    [InlineData("spaces in@example.com")]
    [InlineData("two@@example.com")]
    public void IsValidEmail_RejectsMalformed(string value)
    {
        Assert.False(InputLimits.IsValidEmail(value));
    }

    [Fact]
    public void IsValidEmail_RejectsOverLengthLimit()
    {
        var local = new string('a', InputLimits.MaxEmailLength);
        Assert.False(InputLimits.IsValidEmail($"{local}@example.com"));
    }

    [Theory]
    [InlineData("00")]
    [InlineData("deadBEEF")]
    [InlineData("0123456789abcdefABCDEF")]
    public void IsHex_AcceptsHexStrings(string value)
    {
        Assert.True(InputLimits.IsHex(value));
    }

    [Theory]
    [InlineData("")]
    [InlineData("xyz")]
    [InlineData("12 34")]
    [InlineData(" zz")]
    [InlineData("cafe!")]
    public void IsHex_RejectsNonHex(string value)
    {
        Assert.False(InputLimits.IsHex(value));
    }

    [Fact]
    public void IsBoundedHex_RejectsOverLength()
    {
        Assert.False(InputLimits.IsBoundedHex("abcd", 2));
        Assert.True(InputLimits.IsBoundedHex("abcd", 4));
    }

    [Fact]
    public void IsBoundedHex_RejectsEmptyAndNonHex()
    {
        Assert.False(InputLimits.IsBoundedHex("", 10));
        Assert.False(InputLimits.IsBoundedHex("nothex", 10));
    }
}
