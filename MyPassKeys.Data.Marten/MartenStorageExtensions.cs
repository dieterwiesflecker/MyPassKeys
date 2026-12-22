using Marten;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace MyPassKeys;

public static class MartenStorageExtensions
{
  /// <summary>
  /// Registers the Marten/PostgreSQL backend (<c>ConnectionStrings:Postgres</c>): schema + indexes,
  /// <see cref="IFido2DbService"/> and the unverified <see cref="IRawDocumentStore"/> used by the
  /// startup migration and <c>POST /admin/rekey</c>.
  /// </summary>
  public static IServiceCollection AddMartenStore(this IServiceCollection services, IConfiguration configuration)
  {
    services.AddMarten(options =>
    {
      var connectionString = configuration.GetConnectionString("Postgres");
      options.Connection(connectionString!);
      options.Schema.For<Fido2AppUser>()
        .Identity(x => x.Id)
        .Index(x => new { x.TenantId, x.Username }, idx => idx.IsUnique = true)
        // Cross-tenant lookup: "my tenants" / memberships query by Username across all tenants.
        .Index(x => x.Username);
      options.Schema.For<Fido2StoredCredential>()
        .Identity(x => x.Id)
        .Index(x => new { x.TenantId, x.UserId });
      options.Schema.For<Fido2RefreshToken>()
        .Identity(x => x.Id)
        .Index(x => new { x.TenantId, x.Token })
        .Index(x => new { x.TenantId, x.UserId });
      options.Schema.For<Tenant>()
        .Identity(x => x.Id)
        .GinIndexJsonData() // enables fast @> containment queries on AllowedOrigins and Hosts arrays
        // ServerName is globally unique (case-insensitive) because it doubles as an X-Tenant-ID
        // selector — two tenants sharing a name would make ServerName-based resolution ambiguous.
        .Index(x => x.ServerName, idx =>
        {
          idx.IsUnique = true;
          idx.Casing = Marten.Schema.ComputedIndex.Casings.Lower;
        });
      options.Schema.For<TenantRole>()
        .Identity(x => x.Id)
        .Index(x => new { x.TenantId, x.Name }, idx => idx.IsUnique = true);
      options.Schema.For<TenantGroup>()
        .Identity(x => x.Id)
        .GinIndexJsonData() // enables fast @> containment queries on MemberUserIds / MemberGroupIds / Roles
        .Index(x => new { x.TenantId, x.Name }, idx => idx.IsUnique = true);
    }).UseLightweightSessions();

    services.AddScoped<IFido2DbService, Fido2MartenDbService>();
    services.AddScoped<IRawDocumentStore, MartenRawDocumentStore>();
    return services;
  }
}

/// <summary>Marten implementation of <see cref="IRawDocumentStore"/> — a thin wrapper over the
/// request-scoped session; <see cref="SaveChangesAsync"/> is a single atomic transaction.</summary>
internal sealed class MartenRawDocumentStore(IDocumentSession session) : IRawDocumentStore
{
  public async Task<List<T>> LoadAllAsync<T>() where T : class =>
    (await session.Query<T>().ToListAsync()).ToList();

  public void Store<T>(T document) where T : class => session.Store(document);

  public Task SaveChangesAsync() => session.SaveChangesAsync();
}
