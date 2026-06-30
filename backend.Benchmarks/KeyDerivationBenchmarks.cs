using BenchmarkDotNet.Attributes;
using BenchmarkDotNet.Jobs;
using System.Security.Cryptography;
using System.Text;

[SimpleJob]
[MemoryDiagnoser]
public class KeyDerivationBenchmarks
{
    private const string Password = "BenchmarkTestPassword123!";
    private const string Email = "benchmark@test.com";
    private static readonly byte[] Salt = Encoding.UTF8.GetBytes(Email);

    // --- PBKDF2 ---

    [Benchmark]
    [Arguments(100_000)]
    [Arguments(310_000)]
    [Arguments(600_000)]
    public byte[] PBKDF2(int iterations)
    {
        return Rfc2898DeriveBytes.Pbkdf2(
            Encoding.UTF8.GetBytes(Password),
            Salt,
            iterations,
            HashAlgorithmName.SHA256,
            32
        );
    }

    // --- bcrypt ---

    [Benchmark]
    [Arguments(10)]
    [Arguments(12)]
    [Arguments(14)]
    public string BCrypt(int workFactor)
    {
        return global::BCrypt.Net.BCrypt.HashPassword(Password, workFactor);
    }

    // --- Argon2id ---
    // Argon2id is implemented on the frontend (hash-wasm, Web Crypto API).
    // For backend benchmarking, we use the Konscious.Security.Cryptography library.

    [Benchmark]
    [Arguments(1, 65536, 3)]
    [Arguments(2, 131072, 3)]
    [Arguments(4, 262144, 4)]
    public byte[] Argon2id(int parallelism, int memorySize, int iterations)
    {
        using var argon2 = new Konscious.Security.Cryptography.Argon2id(
            Encoding.UTF8.GetBytes(Password)
        )
        {
            Salt = Salt,
            DegreeOfParallelism = parallelism,
            MemorySize = memorySize,
            Iterations = iterations
        };

        return argon2.GetBytes(32);
    }
}