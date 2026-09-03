using Microsoft.EntityFrameworkCore;
using PasswordManager.Api.Data;
using PasswordManager.Api.Models;
using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.IdentityModel.Tokens;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text;
using Microsoft.AspNetCore.RateLimiting;
using System.Threading.RateLimiting;
using PasswordManager.Api.Security;
using PasswordManager.Api.Validation;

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

// Fail fast on missing/weak JWT signing configuration rather than starting with a
// broken auth setup. In production the secret comes from the Jwt__Secret
// environment variable; locally from appsettings.Development.json (gitignored).
var jwtSecret = builder.Configuration["Jwt:Secret"]
    ?? throw new InvalidOperationException(
        "Jwt:Secret is not configured. Set the Jwt__Secret environment variable " +
        "(production) or add it to appsettings.Development.json (local).");

if (Encoding.UTF8.GetByteCount(jwtSecret) < 32)
{
    throw new InvalidOperationException(
        "Jwt:Secret must be at least 32 bytes (256 bits) for HMAC-SHA256 signing.");
}

var jwtIssuer = builder.Configuration["Jwt:Issuer"]
    ?? throw new InvalidOperationException("Jwt:Issuer is not configured.");
var jwtExpiryMinutes = int.Parse(builder.Configuration["Jwt:ExpiryMinutes"] ?? "60");

builder.Services.AddAuthentication(options =>
{
    options.DefaultAuthenticateScheme = JwtBearerDefaults.AuthenticationScheme;
    options.DefaultChallengeScheme = JwtBearerDefaults.AuthenticationScheme;
})
.AddJwtBearer(options =>
{
    options.MapInboundClaims = false;

    options.TokenValidationParameters = new TokenValidationParameters
    {
        ValidateIssuer = true,
        ValidIssuer = jwtIssuer,
        ValidateAudience = false,
        ValidateLifetime = true,
        ValidateIssuerSigningKey = true,
        IssuerSigningKey = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(jwtSecret))
    };
});

builder.Services.AddAuthorization();

// Rate limiting: protect /register (3 req/min) and /login (5 req/min) against abuse.
// Partitioned per client IP so that one abusive client cannot lock everyone else
// out (a single global window would do exactly that) and so that each attacker is
// throttled independently.
//
// NOTE: this keys on the socket IP. Behind a reverse proxy every request would
// share the proxy's IP, so a real deployment must add ForwardedHeaders middleware
// with a trusted proxy list before relying on this.
builder.Services.AddRateLimiter(options =>
{
    options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;

    options.AddPolicy("login", httpContext =>
        RateLimitPartition.GetFixedWindowLimiter(
            partitionKey: ClientPartitionKey(httpContext),
            factory: _ => new FixedWindowRateLimiterOptions
            {
                PermitLimit = 5,
                Window = TimeSpan.FromMinutes(1),
                QueueLimit = 0
            }));

    options.AddPolicy("register", httpContext =>
        RateLimitPartition.GetFixedWindowLimiter(
            partitionKey: ClientPartitionKey(httpContext),
            factory: _ => new FixedWindowRateLimiterOptions
            {
                PermitLimit = 3,
                Window = TimeSpan.FromMinutes(1),
                QueueLimit = 0
            }));

    static string ClientPartitionKey(HttpContext httpContext) =>
        httpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown";
});

var app = builder.Build();

if (app.Environment.IsDevelopment())
{
    app.MapOpenApi();
}

// Security response headers on every response — kept first so redirects and
// errors carry them too. This API only ever returns JSON, so a very restrictive
// CSP is safe and the API is never meant to be framed.
app.Use(async (context, next) =>
{
    var headers = context.Response.Headers;
    headers["X-Content-Type-Options"] = "nosniff";
    headers["X-Frame-Options"] = "DENY";
    headers["Referrer-Policy"] = "no-referrer";
    headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'";
    await next();
});

if (!app.Environment.IsDevelopment())
{
    app.UseHsts();
}

app.UseHttpsRedirection();
app.UseCors("AllowFrontend");

app.UseRateLimiter();

app.UseAuthentication();
app.UseAuthorization();

app.MapGet("/health", () => Results.Ok(new { status = "ok" }))
   .WithName("GetHealth");

app.MapPost("/register", async (RegisterRequest request, AppDbContext db) =>
{
    request.Email = (request.Email ?? string.Empty).Trim().ToLowerInvariant();

    if (!InputLimits.IsValidEmail(request.Email))
    {
        return Results.BadRequest(new { message = "A valid email is required." });
    }

    if (!InputLimits.IsBoundedHex(request.AuthHash, InputLimits.MaxAuthHashLength)
        || !InputLimits.IsBoundedHex(request.EncryptedSymmetricKey, InputLimits.MaxKeyMaterialLength)
        || !InputLimits.IsBoundedHex(request.Iv, InputLimits.MaxIvLength))
    {
        return Results.BadRequest(new { message = "Invalid or oversized cryptographic material." });
    }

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
        // The client auth hash is hashed again server-side (salted PBKDF2) so a
        // database leak does not yield a value that can be replayed against /login.
        AuthHash = AuthHashHasher.Hash(request.AuthHash),
        EncryptedSymmetricKey = $"{request.EncryptedSymmetricKey}:{request.Iv}",
        CreatedAt = DateTime.UtcNow
    };

    db.Users.Add(user);
    await db.SaveChangesAsync();

    return Results.Created($"/users/{user.Id}", new { id = user.Id, email = user.Email });
})
.WithName("Register")
.RequireRateLimiting("register");

app.MapPost("/login", async (LoginRequest request, AppDbContext db) =>
{
    request.Email = (request.Email ?? string.Empty).Trim().ToLowerInvariant();

    if (!InputLimits.IsValidEmail(request.Email)
        || !InputLimits.IsBoundedHex(request.AuthHash, InputLimits.MaxAuthHashLength))
    {
        return Results.BadRequest(new { message = "Email and auth hash are required." });
    }

    var user = await db.Users.FirstOrDefaultAsync(u => u.Email == request.Email);

    // Always run a verification pass — even when the user does not exist, against
    // a dummy hash — so response time does not reveal whether the e-mail is
    // registered. AuthHashHasher.Verify is itself constant-time.
    var storedHash = user?.AuthHash ?? AuthHashHasher.DummyHash;
    var authHashValid = AuthHashHasher.Verify(request.AuthHash, storedHash);

    if (user is null || !authHashValid)
    {
        return Results.Unauthorized();
    }

    var parts = user.EncryptedSymmetricKey.Split(':');
    if (parts.Length < 2)
    {
        return Results.Problem("Corrupted user data.");
    }
    var encryptedSymmetricKey = parts[0];
    var iv = parts[1];

    // Generate a JWT so the frontend can authenticate future requests
    // (e.g. CRUD operations on vault entries) without re-sending credentials.
    var expiryMinutes = jwtExpiryMinutes;

    var claims = new[]
    {
        new Claim(JwtRegisteredClaimNames.Sub, user.Id.ToString()),
        new Claim(JwtRegisteredClaimNames.Email, user.Email)
    };

    var key = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(jwtSecret));
    var credentials = new SigningCredentials(key, SecurityAlgorithms.HmacSha256);

    var token = new JwtSecurityToken(
        issuer: jwtIssuer,
        claims: claims,
        expires: DateTime.UtcNow.AddMinutes(expiryMinutes),
        signingCredentials: credentials
    );

    var tokenString = new JwtSecurityTokenHandler().WriteToken(token);

    return Results.Ok(new
    {
        encryptedSymmetricKey,
        iv,
        token = tokenString
    });
})
.WithName("Login")
.RequireRateLimiting("login");

app.MapGet("/me", (ClaimsPrincipal user) =>
{
    var email = user.FindFirst(JwtRegisteredClaimNames.Email)?.Value;
    var userId = user.FindFirst(JwtRegisteredClaimNames.Sub)?.Value;

    return Results.Ok(new { userId, email });
})
.RequireAuthorization()
.WithName("Me");

app.MapPost("/vault", async (CreateVaultItemRequest request, AppDbContext db, ClaimsPrincipal user) =>
{
    var userIdClaim = user.FindFirst(JwtRegisteredClaimNames.Sub)?.Value;

    if (userIdClaim is null || !Guid.TryParse(userIdClaim, out var userId))
    {
        return Results.Unauthorized();
    }

    if (!InputLimits.IsBoundedHex(request.EncryptedData, InputLimits.MaxEncryptedDataLength)
        || !InputLimits.IsBoundedHex(request.Iv, InputLimits.MaxIvLength))
    {
        return Results.BadRequest(new { message = "Invalid or oversized encrypted data." });
    }

    var vaultItem = new VaultItem
    {
        Id = Guid.NewGuid(),
        UserId = userId,
        EncryptedData = request.EncryptedData,
        Iv = request.Iv,
        CreatedAt = DateTime.UtcNow,
        UpdatedAt = DateTime.UtcNow
    };

    db.VaultItems.Add(vaultItem);
    await db.SaveChangesAsync();

    return Results.Created($"/vault/{vaultItem.Id}", new { id = vaultItem.Id });
})
.RequireAuthorization()
.WithName("CreateVaultItem");

app.MapGet("/vault", async (AppDbContext db, ClaimsPrincipal user) =>
{
    var userIdClaim = user.FindFirst(JwtRegisteredClaimNames.Sub)?.Value;

    if (userIdClaim is null || !Guid.TryParse(userIdClaim, out var userId))
    {
        return Results.Unauthorized();
    }

    var items = await db.VaultItems
        .Where(item => item.UserId == userId)
        .OrderByDescending(item => item.UpdatedAt)
        .Select(item => new
        {
            id = item.Id,
            encryptedData = item.EncryptedData,
            iv = item.Iv,
            createdAt = item.CreatedAt,
            updatedAt = item.UpdatedAt
        })
        .ToListAsync();

    return Results.Ok(items);
})
.RequireAuthorization()
.WithName("GetVault");

app.MapDelete("/vault/{id}", async (Guid id, AppDbContext db, ClaimsPrincipal user) =>
{
    var userIdClaim = user.FindFirst(JwtRegisteredClaimNames.Sub)?.Value;

    if (userIdClaim is null || !Guid.TryParse(userIdClaim, out var userId))
    {
        return Results.Unauthorized();
    }

    var item = await db.VaultItems.FirstOrDefaultAsync(v => v.Id == id);

    if (item is null)
    {
        return Results.NotFound();
    }

    // Critical check: does this item actually belong to the logged-in user?
    if (item.UserId != userId)
    {
        return Results.Forbid();
    }

    db.VaultItems.Remove(item);
    await db.SaveChangesAsync();

    return Results.NoContent();
})
.RequireAuthorization()
.WithName("DeleteVaultItem");

app.MapPut("/vault/{id}", async (Guid id, UpdateVaultItemRequest request, AppDbContext db, ClaimsPrincipal user) =>
{
    var userIdClaim = user.FindFirst(JwtRegisteredClaimNames.Sub)?.Value;

    if (userIdClaim is null || !Guid.TryParse(userIdClaim, out var userId))
    {
        return Results.Unauthorized();
    }

    if (!InputLimits.IsBoundedHex(request.EncryptedData, InputLimits.MaxEncryptedDataLength)
        || !InputLimits.IsBoundedHex(request.Iv, InputLimits.MaxIvLength))
    {
        return Results.BadRequest(new { message = "Invalid or oversized encrypted data." });
    }

    var item = await db.VaultItems.FirstOrDefaultAsync(v => v.Id == id);

    if (item is null)
    {
        return Results.NotFound();
    }

    if (item.UserId != userId)
    {
        return Results.Forbid();
    }

    item.EncryptedData = request.EncryptedData;
    item.Iv = request.Iv;
    item.UpdatedAt = DateTime.UtcNow;

    await db.SaveChangesAsync();

    return Results.Ok(new { id = item.Id, updatedAt = item.UpdatedAt });
})
.RequireAuthorization()
.WithName("UpdateVaultItem");

app.Run();