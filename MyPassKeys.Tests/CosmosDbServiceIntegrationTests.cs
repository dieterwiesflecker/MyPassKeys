using System.Net;
using System.Text.Json;
using FluentAssertions;
using Microsoft.Azure.Cosmos;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Logging.Abstractions;
using Moq;
using StackExchange.Redis;
using Xunit;

namespace MyPassKeys.Tests;

/// <summary>
/// Runs only when <c>MYPASSKEYS_COSMOS_TEST_CONNECTION</c> is set, e.g. against the local emulator:
/// <code>
/// docker run -d -p 8081:8081 mcr.microsoft.com/cosmosdb/linux/azure-cosmos-emulator:vnext-preview
/// MYPASSKEYS_COSMOS_TEST_CONNECTION="AccountEndpoint=http://localhost:8081/;AccountKey=C2y6yDjf5/R+ob0N8A7Cgv30VRDJIWEHLM+4QDU5DE2nQ9nDuVTqobD4b8mGGyPMbIZnqyMsEcaGQy67XIw/Jw==" \
///   dotnet test --filter "FullyQualifiedName~CosmosDbServiceIntegrationTests"
/// </code>
/// </summary>
public sealed class CosmosFactAttribute : FactAttribute
{
    public const string EnvVar = "MYPASSKEYS_COSMOS_TEST_CONNECTION";

    public CosmosFactAttribute()
    {
        if (string.IsNullOrWhiteSpace(Environment.GetEnvironmentVariable(EnvVar)))
            Skip = $"Set {EnvVar} to a Cosmos DB (emulator) connection string to run.";
    }
}

/// <summary>
/// Integration tests for <see cref="Fido2CosmosDbService"/> against a real Cosmos DB API: seal /
/// verify / anchor invariants, unique-key equivalents of the Marten indexes, cascades, and
/// trusted-tenant credential lookups. Each test class instance gets its own throwaway database.
/// </summary>
public sealed class CosmosDbServiceIntegrationTests : IAsyncLifetime
{
    private static readonly byte[] Kek = Convert.FromBase64String("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=");

    private readonly string _database = $"mpk-test-{Guid.NewGuid():N}";
    private ServiceProvider? _services;
    private Tenant? _current;

    private ServiceProvider Services => _services ?? throw new InvalidOperationException("not initialized");
    private CosmosDocumentStore Store => Services.GetRequiredService<CosmosDocumentStore>();
    private IFido2DbService Db => Services.GetRequiredService<IFido2DbService>();
    private IDocumentIntegrity Integrity => Services.GetRequiredService<IDocumentIntegrity>();

    public async Task InitializeAsync()
    {
        var connection = Environment.GetEnvironmentVariable(CosmosFactAttribute.EnvVar);
        if (string.IsNullOrWhiteSpace(connection)) return; // [CosmosFact] skips every test

        var endpointIsLoopback = connection.Contains("localhost", StringComparison.OrdinalIgnoreCase)
                                 || connection.Contains("127.0.0.1", StringComparison.Ordinal);
        var configuration = new ConfigurationBuilder().AddInMemoryCollection(new Dictionary<string, string?>
        {
            ["Cosmos:ConnectionString"] = connection,
            ["Cosmos:Database"] = _database,
            ["Cosmos:UseLocalEmulator"] = endpointIsLoopback ? "true" : "false",
        }).Build();

        var tenantService = new Mock<ITenantService>();
        tenantService.Setup(t => t.GetCurrentTenantAsync()).ReturnsAsync(() => _current);

        var services = new ServiceCollection();
        services.AddSingleton<ILoggerFactory>(NullLoggerFactory.Instance);
        services.AddSingleton(typeof(ILogger<>), typeof(NullLogger<>));
        services.AddCosmosStore(configuration);
        services.AddSingleton(tenantService.Object);
        services.AddSingleton<IDocumentIntegrity>(new HmacDocumentIntegrity(Kek));
        services.AddSingleton<IVersionAnchor, InMemoryVersionAnchor>();
        services.AddSingleton(new Mock<IConnectionMultiplexer>().Object); // only used for challenges
        _services = services.BuildServiceProvider();

        foreach (var initializer in _services.GetServices<IStorageInitializer>())
            await initializer.InitializeAsync();
    }

    public async Task DisposeAsync()
    {
        if (_services is null) return;
        try { await Store.Client.GetDatabase(_database).DeleteAsync(); }
        catch (CosmosException ex) when (ex.StatusCode == HttpStatusCode.NotFound) { }
        await _services.DisposeAsync();
    }

    private async Task<Tenant> CreateTenantAsync(string name, Action<Tenant>? configure = null)
    {
        var tenant = new Tenant
        {
            ServerName = name,
            AllowedOrigins = [$"https://{name.ToLowerInvariant()}.example.com"],
            Hosts = [$"auth.{name.ToLowerInvariant()}.example.com"],
            JwtIssuer = $"https://issuer.example.com/t/{name}",
            JwtAudience = "api://app",
            ServerDomains = new() { ["https://App.example.com"] = "example.com" },
            DomainRoles = new() { ["Example.com"] = ["app"] },
            JwtKeys =
            [
                new JwtKeyEntry
                {
                    Kid = "kid-1", IsActive = true,
                    PrivateKey = JsonSerializer.SerializeToElement(new { enc = "A256GCM", ct = "abc" }),
                    PublicKey = JsonSerializer.SerializeToElement(new { kty = "EC", crv = "P-256", x = "x", y = "y" })
                }
            ]
        };
        configure?.Invoke(tenant);
        await Db.UpsertTenantAsync(tenant);
        return tenant;
    }

    private static Fido2StoredCredential NewCredential(string id, Guid userId) => new()
    {
        Id = id,
        UserId = userId,
        CredentialId = [1, 2, 3],
        PublicKey = [4, 5, 6],
        CredType = "public-key",
        Transports = ["internal"],
        AttestationObject = [7],
        ClientDataJson = [8]
    };

    [CosmosFact]
    public async Task Tenant_round_trips_with_seal_keys_and_dictionaries_intact()
    {
        var tenant = await CreateTenantAsync("Acme");

        var byId = await Db.GetTenantByIdAsync(tenant.Id);
        byId.Should().NotBeNull();
        byId!.Version.Should().Be(1);
        byId.JwtKeys.Single().PublicKey.GetProperty("crv").GetString().Should().Be("P-256");
        byId.ServerDomains.Should().ContainKey("https://App.example.com"); // keys NOT camel-cased
        byId.DomainRoles.Should().ContainKey("Example.com");

        (await Db.GetTenantByServerNameAsync("  aCME ")).Should().NotBeNull();
        (await Db.GetTenantByHostAsync("AUTH.acme.example.com"))!.Id.Should().Be(tenant.Id);
        (await Db.GetTenantsByOriginAsync("https://acme.example.com/")).Should().ContainSingle();
        (await Db.GetTenantByIssuerAsync(tenant.JwtIssuer))!.Id.Should().Be(tenant.Id);
        (await Db.GetTenantsByIdsAsync([tenant.Id, Guid.NewGuid()])).Should().ContainSingle();
    }

    [CosmosFact]
    public async Task ServerName_is_globally_unique_case_insensitively()
    {
        await CreateTenantAsync("Acme");

        var act = () => CreateTenantAsync("ACME");

        (await act.Should().ThrowAsync<CosmosException>()).Which.StatusCode.Should().Be(HttpStatusCode.Conflict);
    }

    [CosmosFact]
    public async Task Username_is_unique_per_tenant_but_not_across_tenants()
    {
        var a = await CreateTenantAsync("A");
        var b = await CreateTenantAsync("B");

        await Db.UpsertUserForTenantAsync(a.Id, new Fido2AppUser { Username = "Bob@Example.com" });
        await Db.UpsertUserForTenantAsync(b.Id, new Fido2AppUser { Username = "bob@example.com" });
        var duplicate = () => Db.UpsertUserForTenantAsync(a.Id, new Fido2AppUser { Username = "bob@example.com" });

        (await duplicate.Should().ThrowAsync<CosmosException>()).Which.StatusCode.Should().Be(HttpStatusCode.Conflict);
        (await Db.GetMembershipsByUsernameAsync("BOB@example.com")).Should().HaveCount(2);
        (await Db.GetUserByUsernameForTenantAsync(a.Id, " bob@EXAMPLE.com ")).Should().NotBeNull();
    }

    [CosmosFact]
    public async Task Direct_database_edit_fails_seal_verification()
    {
        var tenant = await CreateTenantAsync("Acme");
        var user = new Fido2AppUser { Username = "eve@example.com", Roles = ["app"] };
        await Db.UpsertUserForTenantAsync(tenant.Id, user);

        // Attacker with DB write access escalates the stored roles without the MAC key.
        var stored = (await Store.ReadAsync<Fido2AppUser>(user.Id.ToString("D"), tenant.Id.ToString("D")))!;
        stored.Roles.Add(BuiltInTenantRoles.TenantAdmin);
        await Store.UpsertAsync(stored);

        var read = () => Db.GetUserByIdForTenantAsync(tenant.Id, user.Id);
        await read.Should().ThrowAsync<DocumentTamperedException>();
    }

    [CosmosFact]
    public async Task Restoring_an_older_validly_sealed_copy_fails_the_rollback_check()
    {
        var tenant = await CreateTenantAsync("Acme");
        var user = new Fido2AppUser { Username = "ann@example.com", Roles = [BuiltInTenantRoles.TenantAdmin] };
        await Db.UpsertUserForTenantAsync(tenant.Id, user);
        var oldCopy = (await Store.ReadAsync<Fido2AppUser>(user.Id.ToString("D"), tenant.Id.ToString("D")))!;

        user.Roles.Clear(); // admin revoked → version 2
        await Db.UpsertUserForTenantAsync(tenant.Id, user);
        await Store.UpsertAsync(oldCopy); // attacker restores version 1 (valid seal)

        var read = () => Db.GetUserByIdForTenantAsync(tenant.Id, user.Id);
        await read.Should().ThrowAsync<DocumentTamperedException>();
    }

    [CosmosFact]
    public async Task Deleting_a_user_cascades_to_credentials_tokens_and_group_membership()
    {
        var tenant = await CreateTenantAsync("Acme");
        var user = new Fido2AppUser { Username = "carl@example.com" };
        var other = new Fido2AppUser { Username = "dora@example.com" };
        await Db.UpsertUserForTenantAsync(tenant.Id, user);
        await Db.UpsertUserForTenantAsync(tenant.Id, other);
        await Db.UpsertCredentialForTenantAsync(tenant.Id, NewCredential("cred-carl", user.Id));
        await Db.UpsertCredentialForTenantAsync(tenant.Id, NewCredential("cred-dora", other.Id));
        await Db.UpsertGroupForTenantAsync(tenant.Id, new TenantGroup { Name = "devs", MemberUserIds = [user.Id, other.Id] });

        _current = tenant;
        await Db.UpsertRefreshTokenAsync(new Fido2RefreshToken { Id = Guid.NewGuid(), Token = "rt-carl", UserId = user.Id, Expiry = DateTime.UtcNow.AddDays(1) });

        await Db.DeleteUserForTenantAsync(tenant.Id, user.Id);

        (await Db.GetUserByIdForTenantAsync(tenant.Id, user.Id)).Should().BeNull();
        (await Db.GetCredentialsByUserIdForTenantAsync(tenant.Id, user.Id)).Should().BeEmpty();
        (await Db.GetRefreshTokenAsync("rt-carl")).Should().BeNull();
        (await Db.GetGroupByNameForTenantAsync(tenant.Id, "devs"))!.MemberUserIds.Should().Equal(other.Id);
        (await Db.GetCredentialsByUserIdForTenantAsync(tenant.Id, other.Id)).Should().ContainSingle();
    }

    [CosmosFact]
    public async Task Trusted_tenant_credential_lookup_stays_single_homed()
    {
        var home = await CreateTenantAsync("Home");
        var target = await CreateTenantAsync("Target");
        var userId = Guid.NewGuid();
        await Db.UpsertCredentialForTenantAsync(home.Id, NewCredential("shared-cred", userId));

        _current = target;
        (await Db.GetCredentialByIdAsync("shared-cred")).Should().BeNull(); // not visible untrusted

        var trusted = await Db.GetCredentialByIdForTenantsAsync("shared-cred", [home.Id]);
        trusted.Should().NotBeNull();
        trusted!.SignatureCounter = 42;
        await Db.UpsertCredentialForTenantAsync(trusted.TenantId, trusted); // counter update

        (await Db.GetCredentialByIdForTenantsAsync("shared-cred", [home.Id]))!.SignatureCounter.Should().Be(42);
        (await Db.GetCredentialByIdAsync("shared-cred")).Should().BeNull(); // still not re-homed
        (await Db.GetCredentialByIdForTenantsAsync("shared-cred", [])).Should().BeNull();
    }

    [CosmosFact]
    public async Task Revoking_refresh_tokens_reseals_them_and_sets_RevokedAt()
    {
        var tenant = await CreateTenantAsync("Acme");
        _current = tenant;
        var userId = Guid.NewGuid();
        await Db.UpsertRefreshTokenAsync(new Fido2RefreshToken { Id = Guid.NewGuid(), Token = "t1", UserId = userId, Expiry = DateTime.UtcNow.AddDays(1) });
        await Db.UpsertRefreshTokenAsync(new Fido2RefreshToken { Id = Guid.NewGuid(), Token = "t2", UserId = Guid.NewGuid(), Expiry = DateTime.UtcNow.AddDays(1) });

        await Db.RevokeUserRefreshTokensAsync(userId);
        (await Db.GetRefreshTokenAsync("t1"))!.IsRevoked.Should().BeTrue();
        (await Db.GetRefreshTokenAsync("t2"))!.IsRevoked.Should().BeFalse();

        await Db.RevokeAllRefreshTokensAsync(tenant.Id);
        var t2 = (await Db.GetRefreshTokenAsync("t2"))!;
        t2.IsRevoked.Should().BeTrue();
        t2.RevokedAt.Should().NotBeNull();
    }

    [CosmosFact]
    public async Task Role_and_group_cascades_work_within_the_tenant()
    {
        var tenant = await CreateTenantAsync("Acme");
        var role = new TenantRole { Name = "ops", Permissions = ["users:read"] };
        await Db.UpsertRoleForTenantAsync(tenant.Id, role);
        var user = new Fido2AppUser { Username = "olga@example.com", Roles = ["ops", "app"] };
        await Db.UpsertUserForTenantAsync(tenant.Id, user);
        var parent = new TenantGroup { Name = "parent", Roles = ["ops"] };
        var child = new TenantGroup { Name = "child" };
        parent.MemberGroupIds.Add(child.Id);
        await Db.UpsertGroupForTenantAsync(tenant.Id, parent);
        await Db.UpsertGroupForTenantAsync(tenant.Id, child);

        var duplicateRole = () => Db.UpsertRoleForTenantAsync(tenant.Id, new TenantRole { Name = "ops" });
        (await duplicateRole.Should().ThrowAsync<CosmosException>()).Which.StatusCode.Should().Be(HttpStatusCode.Conflict);

        await Db.RemoveRoleFromAllUsersForTenantAsync(tenant.Id, "ops");
        await Db.RemoveRoleFromAllGroupsForTenantAsync(tenant.Id, "ops");
        await Db.DeleteRoleForTenantAsync(tenant.Id, role.Id);
        await Db.DeleteGroupForTenantAsync(tenant.Id, child.Id);

        (await Db.GetUserByIdForTenantAsync(tenant.Id, user.Id))!.Roles.Should().Equal("app");
        var reloadedParent = (await Db.GetGroupByIdForTenantAsync(tenant.Id, parent.Id))!;
        reloadedParent.Roles.Should().BeEmpty();
        reloadedParent.MemberGroupIds.Should().BeEmpty();
        (await Db.GetRoleByNameForTenantAsync(tenant.Id, "ops")).Should().BeNull();
        (await Db.GetGroupsForTenantAsync(tenant.Id)).Should().ContainSingle();
    }

    [CosmosFact]
    public async Task Deleting_a_tenant_removes_all_its_documents_only()
    {
        var doomed = await CreateTenantAsync("Doomed");
        var keep = await CreateTenantAsync("Keep");
        foreach (var t in new[] { doomed, keep })
        {
            var user = new Fido2AppUser { Username = "u@example.com" };
            await Db.UpsertUserForTenantAsync(t.Id, user);
            await Db.UpsertCredentialForTenantAsync(t.Id, NewCredential($"cred-{t.ServerName}", user.Id));
            await Db.UpsertRoleForTenantAsync(t.Id, new TenantRole { Name = "r" });
            await Db.UpsertGroupForTenantAsync(t.Id, new TenantGroup { Name = "g" });
        }

        await Db.DeleteTenantAsync(doomed.Id);

        (await Db.GetTenantByIdAsync(doomed.Id)).Should().BeNull();
        (await Db.GetUsersForTenantAsync(doomed.Id)).Should().BeEmpty();
        (await Db.GetRolesForTenantAsync(doomed.Id)).Should().BeEmpty();
        (await Db.GetGroupsForTenantAsync(doomed.Id)).Should().BeEmpty();
        (await Db.GetUsersForTenantAsync(keep.Id)).Should().ContainSingle();
        (await Db.GetAllTenantsAsync()).Select(t => t.Id).Should().Equal(keep.Id);
    }

    [CosmosFact]
    public async Task Raw_store_loads_unverified_documents_and_persists_reseals()
    {
        var tenant = await CreateTenantAsync("Acme");
        await Db.UpsertUserForTenantAsync(tenant.Id, new Fido2AppUser { Username = "x@example.com" });

        var raw = Services.CreateScope().ServiceProvider.GetRequiredService<IRawDocumentStore>();
        var user = (await raw.LoadAllAsync<Fido2AppUser>()).Single();
        Integrity.Seal(user);
        raw.Store(user);
        await raw.SaveChangesAsync();

        // Version advanced without the anchor having been recorded: a read repairs it upward.
        (await Db.GetUserByIdForTenantAsync(tenant.Id, user.Id))!.Version.Should().Be(2);
    }

    /// <summary>In-memory twin of <see cref="RedisVersionAnchor"/> (same adopt / repair / reject rules).</summary>
    private sealed class InMemoryVersionAnchor : IVersionAnchor
    {
        private readonly Dictionary<string, long> _anchors = new();

        private static string Key(object doc) => $"{doc.GetType().Name}:{CosmosLayout.Id(doc)}";

        public Task CheckAsync(object document)
        {
            var version = HmacDocumentIntegrity.GetVersion(document);
            if (_anchors.TryGetValue(Key(document), out var anchor) && version < anchor)
                throw new DocumentTamperedException($"rollback: {version} < {anchor}");
            _anchors[Key(document)] = Math.Max(version, anchor);
            return Task.CompletedTask;
        }

        public Task RecordAsync(object document)
        {
            _anchors[Key(document)] = HmacDocumentIntegrity.GetVersion(document);
            return Task.CompletedTask;
        }
    }
}
