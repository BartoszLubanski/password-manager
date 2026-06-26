using Microsoft.EntityFrameworkCore;
using PasswordManager.Api.Data;
using PasswordManager.Api.Models;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddOpenApi();

builder.Services.AddCors(options =>
{
    options.AddPolicy("AllowFrontend", policy =>
    {
        policy.WithOrigins("http://localhost:5173")
              .AllowAnyHeader()
              .AllowAnyMethod();
    });
});

builder.Services.AddDbContext<AppDbContext>(options =>
    options.UseNpgsql(builder.Configuration.GetConnectionString("DefaultConnection")));

var app = builder.Build();

if (app.Environment.IsDevelopment())
{
    app.MapOpenApi();
}

app.UseHttpsRedirection();
app.UseCors("AllowFrontend");

app.MapGet("/health", () => Results.Ok(new { status = "ok" }))
   .WithName("GetHealth");

app.MapPost("/register", async (RegisterRequest request, AppDbContext db) =>
{
    // Check if a user with this email already exists.
    var existingUser = await db.Users.FirstOrDefaultAsync(u => u.Email == request.Email);
    if (existingUser is not null)
    {
        return Results.Conflict(new { message = "An account with this email already exists." });
    }

    var user = new User
    {
        Id = Guid.NewGuid(),
        Email = request.Email,
        AuthHash = request.AuthHash,
        EncryptedSymmetricKey = $"{request.EncryptedSymmetricKey}:{request.Iv}",
        CreatedAt = DateTime.UtcNow
    };

    db.Users.Add(user);
    await db.SaveChangesAsync();

    return Results.Created($"/users/{user.Id}", new { id = user.Id, email = user.Email });
})
.WithName("Register");

app.MapPost("/login", async (LoginRequest request, AppDbContext db) =>
{
    var user = await db.Users.FirstOrDefaultAsync(u => u.Email == request.Email);

    if (user is null || user.AuthHash != request.AuthHash)
    {
        return Results.Unauthorized();
    }

    // Split the combined "ciphertext:iv" string back into its two parts.
    var parts = user.EncryptedSymmetricKey.Split(':');
    var encryptedSymmetricKey = parts[0];
    var iv = parts[1];

    return Results.Ok(new
    {
        encryptedSymmetricKey,
        iv
    });
})
.WithName("Login");

app.Run();