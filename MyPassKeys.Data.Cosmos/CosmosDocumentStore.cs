using System.Net;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.Azure.Cosmos;
using Microsoft.Extensions.Logging;

namespace MyPassKeys;

/// <summary>Configuration bound from the <c>Cosmos</c> section.</summary>
public sealed class CosmosStoreOptions
{
  /// <summary>Account connection string (AccountEndpoint=...;AccountKey=...). Alternatively
  /// <c>ConnectionStrings:Cosmos</c>. Takes precedence over <see cref="AccountEndpoint"/>.</summary>
  public string? ConnectionString { get; set; }

  /// <summary>Account endpoint for keyless (Microsoft Entra ID / managed identity) auth via
  /// DefaultAzureCredential. The identity needs the "Cosmos DB Built-in Data Contributor" data-plane
  /// role. Data-plane RBAC cannot create databases/containers — provision them up front (see
  /// MyPassKeys.Functions/README.md) and set <see cref="CreateIfNotExists"/> to false.</summary>
  public string? AccountEndpoint { get; set; }

  public string Database { get; set; } = "mypasskeys";

  /// <summary>Create the database and containers (with their unique-key policies) at startup.</summary>
  public bool CreateIfNotExists { get; set; } = true;

  /// <summary>Optional shared (database-level) manual throughput in RU/s, used only when the
  /// database is created. Leave unset for serverless accounts.</summary>
  public int? DatabaseThroughput { get; set; }

  /// <summary>Local emulator only: use Gateway mode and accept the emulator's self-signed
  /// certificate. Refused unless the endpoint is localhost / 127.0.0.1.</summary>
  public bool UseLocalEmulator { get; set; }
}

/// <summary>
/// Storage envelope. Domain documents are stored unchanged under <c>doc</c>; the envelope adds the
/// Cosmos <c>id</c>, the partition key <c>pk</c> and, for tenants, the lower-cased ServerName that
/// backs the global case-insensitive uniqueness constraint (the Marten computed index equivalent).
/// Keeping the domain types out of Cosmos' system properties means no model changes are needed.
/// </summary>
internal sealed class CosmosEnvelope<T>
{
  [JsonPropertyName("id")] public required string Id { get; init; }
  [JsonPropertyName("pk")] public required string Pk { get; init; }
  [JsonPropertyName("doc")] public required T Doc { get; init; }

  [JsonPropertyName("serverNameLower")]
  [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
  public string? ServerNameLower { get; init; }
}

/// <summary>
/// Container layout. One container per document type (mirrors Marten's one-table-per-type) so
/// unique-key policies never see documents of another type (Cosmos treats a missing unique-key path
/// as a value, so mixed containers would collide). Tenant-scoped types are partitioned by tenant id,
/// so every tenant-scoped query is a single-partition query and per-tenant uniqueness is native.
/// Tenants share one constant partition so the ServerName unique key is global; tenants are few
/// and small, far below the 20 GB logical-partition limit.
/// </summary>
internal static class CosmosLayout
{
  public const string TenantPartition = "tenant";

  public sealed record ContainerSpec(string Name, string[] UniqueKeyPaths);

  public static readonly ContainerSpec Tenants = new("tenants", ["/serverNameLower"]);
  public static readonly ContainerSpec Users = new("users", ["/doc/username"]);
  public static readonly ContainerSpec Credentials = new("credentials", []);
  public static readonly ContainerSpec RefreshTokens = new("refreshTokens", []);
  public static readonly ContainerSpec Roles = new("roles", ["/doc/name"]);
  public static readonly ContainerSpec Groups = new("groups", ["/doc/name"]);

  public static readonly ContainerSpec[] All = [Tenants, Users, Credentials, RefreshTokens, Roles, Groups];

  public static ContainerSpec For<T>() =>
    typeof(T) == typeof(Tenant) ? Tenants
    : typeof(T) == typeof(Fido2AppUser) ? Users
    : typeof(T) == typeof(Fido2StoredCredential) ? Credentials
    : typeof(T) == typeof(Fido2RefreshToken) ? RefreshTokens
    : typeof(T) == typeof(TenantRole) ? Roles
    : typeof(T) == typeof(TenantGroup) ? Groups
    : throw new ArgumentException($"No Cosmos container for {typeof(T).Name}.");

  public static string Id(object doc) => doc switch
  {
    Tenant t => t.Id.ToString("D"),
    Fido2AppUser u => u.Id.ToString("D"),
    Fido2StoredCredential c => c.Id,
    Fido2RefreshToken rt => rt.Id.ToString("D"),
    TenantRole r => r.Id.ToString("D"),
    TenantGroup g => g.Id.ToString("D"),
    _ => throw new ArgumentException($"No Cosmos mapping for {doc.GetType().Name}.")
  };

  public static string Pk(object doc) => doc switch
  {
    Tenant => TenantPartition,
    Fido2AppUser u => u.TenantId.ToString("D"),
    Fido2StoredCredential c => c.TenantId.ToString("D"),
    Fido2RefreshToken rt => rt.TenantId.ToString("D"),
    TenantRole r => r.TenantId.ToString("D"),
    TenantGroup g => g.TenantId.ToString("D"),
    _ => throw new ArgumentException($"No Cosmos mapping for {doc.GetType().Name}.")
  };

  public static string Pk(Guid tenantId) => tenantId.ToString("D");
}

/// <summary>
/// Thin, type-mapped wrapper over the Cosmos containers. Deliberately knows NOTHING about
/// integrity seals or version anchors — that plumbing lives in <see cref="Fido2CosmosDbService"/>
/// (verified path) and is intentionally skipped only by <see cref="CosmosRawDocumentStore"/>.
/// Queries are parameterized SQL over the envelope (<c>c.doc.*</c>); never interpolate values.
/// </summary>
public sealed class CosmosDocumentStore
{
  /// <summary>Serializer for envelopes + domain docs: camelCase, case-insensitive. Dictionary keys
  /// are left untouched (DictionaryKeyPolicy unset) so ServerDomains/DomainRoles round-trip as-is.</summary>
  internal static readonly JsonSerializerOptions SerializerOptions = new(JsonSerializerDefaults.Web);

  private readonly Database _database;

  internal CosmosDocumentStore(CosmosClient client, CosmosStoreOptions options)
  {
    Client = client;
    Options = options;
    _database = client.GetDatabase(options.Database);
  }

  internal CosmosClient Client { get; }
  internal CosmosStoreOptions Options { get; }

  private Container ContainerFor<T>() => _database.GetContainer(CosmosLayout.For<T>().Name);

  internal async Task UpsertAsync<T>(T doc) where T : class
  {
    var envelope = new CosmosEnvelope<T>
    {
      Id = CosmosLayout.Id(doc),
      Pk = CosmosLayout.Pk(doc),
      Doc = doc,
      ServerNameLower = doc is Tenant t ? t.ServerName.ToLowerInvariant() : null
    };
    await ContainerFor<T>().UpsertItemAsync(envelope, new PartitionKey(envelope.Pk));
  }

  internal async Task<T?> ReadAsync<T>(string id, string pk) where T : class
  {
    try
    {
      var response = await ContainerFor<T>().ReadItemAsync<CosmosEnvelope<T>>(id, new PartitionKey(pk));
      return response.Resource.Doc;
    }
    catch (CosmosException ex) when (ex.StatusCode == HttpStatusCode.NotFound)
    {
      return null;
    }
  }

  /// <summary>
  /// Runs <c>SELECT VALUE c.doc FROM c WHERE {where}</c>. <paramref name="pk"/> scopes the query to
  /// one partition (tenant-scoped reads); null fans out across partitions (cross-tenant reads).
  /// </summary>
  internal Task<List<T>> QueryAsync<T>(string? where, string? pk, params (string Name, object Value)[] parameters)
    where T : class =>
    RunAsync<T>(ContainerFor<T>(), "SELECT VALUE c.doc FROM c" + (where is null ? "" : " WHERE " + where), pk, parameters);

  internal async Task<T?> QueryFirstAsync<T>(string where, string? pk, params (string Name, object Value)[] parameters)
    where T : class =>
    (await QueryAsync<T>(where, pk, parameters)).FirstOrDefault();

  internal async Task DeleteAsync<T>(string id, string pk) where T : class
  {
    try
    {
      await ContainerFor<T>().DeleteItemAsync<CosmosEnvelope<T>>(id, new PartitionKey(pk));
    }
    catch (CosmosException ex) when (ex.StatusCode == HttpStatusCode.NotFound)
    {
      // Already gone — deletes are idempotent.
    }
  }

  /// <summary>Deletes every document of <typeparamref name="T"/> matching <paramref name="where"/>
  /// within one partition (the Marten DeleteWhere equivalent; not atomic across documents).</summary>
  internal async Task DeleteWhereAsync<T>(string where, string pk, params (string Name, object Value)[] parameters)
    where T : class
  {
    var ids = await RunAsync<string>(ContainerFor<T>(), "SELECT VALUE c.id FROM c WHERE " + where, pk, parameters);
    foreach (var id in ids)
      await DeleteAsync<T>(id, pk);
  }

  private static async Task<List<TResult>> RunAsync<TResult>(
    Container container, string sql, string? pk, (string Name, object Value)[] parameters)
  {
    var query = new QueryDefinition(sql);
    foreach (var (name, value) in parameters)
      query = query.WithParameter(name, value);

    var requestOptions = pk is null ? null : new QueryRequestOptions { PartitionKey = new PartitionKey(pk) };
    var results = new List<TResult>();
    using var iterator = container.GetItemQueryIterator<TResult>(query, requestOptions: requestOptions);
    while (iterator.HasMoreResults)
      results.AddRange(await iterator.ReadNextAsync());
    return results;
  }
}
