using Microsoft.EntityFrameworkCore;
using PasswordManager.Api.Models;

namespace PasswordManager.Api.Data;

public class AppDbContext : DbContext
{
    public AppDbContext(DbContextOptions<AppDbContext> options) : base(options)
    {
    }

    public DbSet<User> Users { get; set; }
    public DbSet<VaultItem> VaultItems { get; set; }

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        // Prevent duplicate accounts — enforced at database level,
        // not just application level (race condition protection).
        modelBuilder.Entity<User>()
            .HasIndex(u => u.Email)
            .IsUnique();

        // Speed up vault queries — GET /vault filters by UserId on every request.
        modelBuilder.Entity<VaultItem>()
            .HasIndex(v => v.UserId);
    }
}