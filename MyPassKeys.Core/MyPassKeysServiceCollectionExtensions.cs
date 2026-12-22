using System.Text.Json.Serialization;
using System.Threading.RateLimiting;
using Fido2NetLib;
using Fido2NetLib.Objects;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Cors.Infrastructure;
using StackExchange.Redis;

namespace MyPassKeys;

/// <summary>
/// Host-agnostic service registration shared by every MyPassKeys host (Docker/Kestrel and Azure
/// Functions). The host adds exactly one storage backend on top — <c>AddMartenStore()</c>
/// (MyPassKeys.Data.Marten) or <c>AddCosmosStore()</c> (MyPassKeys.Data.Cosmos) — which registers
/// <see cref="IFido2DbService"/> and <see cref="IRawDocumentStore"/>.
/// </summary>
public static class MyPassKeysServiceCollectionExtensions
{
  public static WebApplicationBuilder AddMyPassKeysCore(this WebApplicationBuilder builder)
  {
    var services = builder.Services;
    var configuration = builder.Configuration;

    services.ConfigureHttpJsonOptions(options =>
    {
      options.SerializerOptions.TypeInfoResolverChain.Insert(0, AppJsonSerializerContext.Default);
      // Portal contract: the frontend reads camelCase fields (myRole, admins, ownerDisplayName, ...).
      // Library types (Fido2NetLib WebAuthn options) carry explicit [JsonPropertyName] which wins over
      // the policy, so their wire format is unaffected.
      options.SerializerOptions.PropertyNamingPolicy = System.Text.Json.JsonNamingPolicy.CamelCase;
      options.SerializerOptions.PropertyNameCaseInsensitive = true;
    });

    // --- Redis --- (challenges, DPoP JTI replay, tenant cache, version anchors, session cutoffs)
    services.AddSingleton<IConnectionMultiplexer>(_ =>
    {
      var connectionString = configuration.GetConnectionString("Redis");
      if (string.IsNullOrEmpty(connectionString))
        throw new InvalidOperationException("RedisConnectionString is not configured.");

      var options = ConfigurationOptions.Parse(connectionString);
      options.AbortOnConnectFail = false; // Allow retries if Redis is not ready yet
      return ConnectionMultiplexer.Connect(options);
    });

    services.AddHttpContextAccessor();

    // Services for multi-tenancy support
    services.AddScoped<ITenantService, TenantService>();
    services.AddScoped<IFido2Factory, Fido2Factory>();
    services.AddScoped<Fido2Service>();
    services.AddScoped<TokenService>();

    // Envelope encryption for tenant JWT signing private keys. The KEK comes from configuration
    // (MyPassKeys:KeyEncryptionKey — environment / secret store, never the database), so a DB or
    // Redis dump alone cannot recover signing keys and forge tokens. Validated at startup: a
    // missing or malformed KEK fails fast here rather than at first token issuance.
    services.AddSingleton<IKeyProtector>(sp =>
      AesGcmKeyProtector.FromConfiguration(sp.GetRequiredService<IConfiguration>()));

    // HMAC integrity seals over security-critical documents (users' roles, groups, role catalog,
    // credentials, refresh tokens, sensitive tenant fields). MAC keys are HKDF-derived from the
    // same KEK ring, so no extra secret is provisioned. Sealing/verification is centralized in
    // the IFido2DbService implementation (+ TenantService for Redis cache hits); a document
    // altered by a direct DB write fails verification and the request dies with
    // DocumentTamperedException.
    services.AddSingleton<IDocumentIntegrity>(sp =>
      HmacDocumentIntegrity.FromConfiguration(sp.GetRequiredService<IConfiguration>()));

    // Rollback protection: each sealed write bumps the document's Version (inside the MAC) and
    // anchors it in Redis; reading an older, validly-sealed copy then fails the anchor check.
    // After restoring a database backup, start ONCE with MyPassKeys:ResetVersionAnchors=true.
    services.AddSingleton<IVersionAnchor, RedisVersionAnchor>();

    services.AddHttpClient();
    services.AddSingleton<EmailService>();
    services.AddHostedService<BackgroundKeyManagementService>();

    // --- Rate Limiting ---
    // Partitioned by IP because UseRateLimiter runs before authentication. NOTE: the limiter is
    // in-memory, so limits apply per process/instance (per scaled-out instance on Azure Functions).
    services.AddRateLimiter(options =>
    {
      options.RejectionStatusCode = StatusCodes.Status429TooManyRequests;

      // "auth": 10 requests/min per IP — covers the FIDO2 ceremony endpoints (login + registration).
      options.AddPolicy("auth", httpContext => FixedWindowPerIp(httpContext, 10, TimeSpan.FromMinutes(1)));
      // "refresh": 20 requests/min per IP — token refresh can be called more frequently by active clients.
      options.AddPolicy("refresh", httpContext => FixedWindowPerIp(httpContext, 20, TimeSpan.FromMinutes(1)));
      options.AddPolicy("email", httpContext => FixedWindowPerIp(httpContext, 5, TimeSpan.FromMinutes(1)));
      // "tenant-create": 5 new tenants/hour per IP. Self-service tenant creation mints an ECDSA
      // key pair and seeds roles/users, so it is far more expensive than a normal request — this
      // caps spam/resource-exhaustion. A per-user count cap (MyPassKeys:MaxTenantsPerUser) is
      // enforced inside the endpoint.
      options.AddPolicy("tenant-create", httpContext => FixedWindowPerIp(httpContext, 5, TimeSpan.FromHours(1)));
    });

    services.AddAuthentication("Dpop")
      .AddScheme<AuthenticationSchemeOptions, Fido2TokenAuthenticationHandler>("Dpop", null);

    services.AddAuthorization();

    services.AddCors(options =>
    {
      options.AddPolicy("AllowFrontend",
        policy =>
        {
          // Fallback if the TenantService doesn't return a specific policy.
          policy.WithOrigins("http://localhost:5173")
            .AllowAnyHeader()
            .AllowAnyMethod()
            .AllowCredentials();
        });
    });

    // Custom CORS policy provider to handle tenant-specific origins dynamically
    services.AddTransient<ICorsPolicyProvider, TenantCorsPolicyProvider>();

    return builder;
  }

  private static RateLimitPartition<string> FixedWindowPerIp(HttpContext httpContext, int permitLimit, TimeSpan window) =>
    RateLimitPartition.GetFixedWindowLimiter(
      partitionKey: httpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown",
      factory: _ => new FixedWindowRateLimiterOptions
      {
        PermitLimit = permitLimit,
        Window = window,
        QueueProcessingOrder = QueueProcessingOrder.OldestFirst,
        QueueLimit = 0
      });
}

// AOT-safe records for well-known endpoints
public record WebAuthnOriginsResponse(IEnumerable<string> origins);

// Note: For strict AOT compatibility, replace 'object' with the exact
// class/record type of your PublicKey (e.g., JsonWebKey or your custom class).
public record JwksResponse(IEnumerable<object> keys);

[JsonSerializable(typeof(Fido2Endpoints.AssertionOptionsRequest))]
[JsonSerializable(typeof(Fido2Endpoints.LoginResponse))]
[JsonSerializable(typeof(Fido2Endpoints.ErrorResponse))]
[JsonSerializable(typeof(CredentialCreateOptions))]
[JsonSerializable(typeof(RegisteredPublicKeyCredential))]
[JsonSerializable(typeof(AssertionOptions))]
[JsonSerializable(typeof(AuthenticatorAttestationRawResponse))]
[JsonSerializable(typeof(AuthenticatorAssertionRawResponse))]
[JsonSerializable(typeof(Fido2AppUser))]
[JsonSerializable(typeof(List<Fido2AppUser>))]
[JsonSerializable(typeof(UserEndpoints.UpsertUserRequest))]
[JsonSerializable(typeof(UserEndpoints.UpdateUserRequest))]
[JsonSerializable(typeof(UserEndpoints.UpdateUserRolesRequest))]
[JsonSerializable(typeof(TenantEndpoints.UpdateTenantRequest))]
[JsonSerializable(typeof(TenantEndpoints.CreateTenantRequest))]
[JsonSerializable(typeof(TenantEndpoints.TenantView))]
[JsonSerializable(typeof(List<TenantEndpoints.TenantView>))]
[JsonSerializable(typeof(UserEndpoints.UserRolesResponse))]
[JsonSerializable(typeof(UserEndpoints.MeResponse))]
[JsonSerializable(typeof(UserEndpoints.RevokeSessionsResponse))]
[JsonSerializable(typeof(TenantRole))]
[JsonSerializable(typeof(List<TenantRole>))]
[JsonSerializable(typeof(RoleEndpoints.CreateRoleRequest))]
[JsonSerializable(typeof(RoleEndpoints.UpdateRoleRequest))]
[JsonSerializable(typeof(TenantGroup))]
[JsonSerializable(typeof(List<TenantGroup>))]
[JsonSerializable(typeof(GroupEndpoints.CreateGroupRequest))]
[JsonSerializable(typeof(GroupEndpoints.UpdateGroupRequest))]
[JsonSerializable(typeof(GroupEndpoints.GroupMembersResponse))]
[JsonSerializable(typeof(GroupEndpoints.MembershipCheckResponse))]
[JsonSerializable(typeof(Fido2RefreshToken))]
[JsonSerializable(typeof(Fido2Endpoints.RefreshTokenRequest))]
[JsonSerializable(typeof(Fido2Endpoints.ExchangeTokenRequest))]
[JsonSerializable(typeof(EmailVerificationEndpoints.EmailVerificationRequest))]
[JsonSerializable(typeof(EmailVerificationEndpoints.VerifyCodeRequest))]
[JsonSerializable(typeof(WebAuthnOriginsResponse))]
[JsonSerializable(typeof(JwksResponse))]
[JsonSerializable(typeof(AdminEndpoints.RekeyResponse))]
[JsonSourceGenerationOptions(PropertyNamingPolicy = JsonKnownNamingPolicy.CamelCase)]
internal partial class AppJsonSerializerContext : JsonSerializerContext
{
}
