using Azure.Identity;
using Microsoft.Azure.Cosmos;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;

namespace MyPassKeys;

public static class CosmosStorageExtensions
{
  /// <summary>
  /// Registers the Azure Cosmos DB (NoSQL API) backend: <see cref="IFido2DbService"/>, the
  /// unverified <see cref="IRawDocumentStore"/> (startup migration + <c>POST /admin/rekey</c>) and,
  /// unless <c>Cosmos:CreateIfNotExists=false</c>, an <see cref="IStorageInitializer"/> that creates
  /// the database and containers. Configuration: section <c>Cosmos</c> (see
  /// <see cref="CosmosStoreOptions"/>) or <c>ConnectionStrings:Cosmos</c>.
  /// </summary>
  public static IServiceCollection AddCosmosStore(this IServiceCollection services, IConfiguration configuration)
  {
    var options = configuration.GetSection("Cosmos").Get<CosmosStoreOptions>() ?? new CosmosStoreOptions();
    if (string.IsNullOrWhiteSpace(options.ConnectionString))
      options.ConnectionString = configuration.GetConnectionString("Cosmos");

    services.AddSingleton(options);
    services.AddSingleton(_ => CreateClient(options));
    services.AddSingleton(sp => new CosmosDocumentStore(sp.GetRequiredService<CosmosClient>(), options));

    services.AddScoped<IFido2DbService, Fido2CosmosDbService>();
    services.AddScoped<IRawDocumentStore, CosmosRawDocumentStore>();

    if (options.CreateIfNotExists)
      services.AddSingleton<IStorageInitializer, CosmosStorageInitializer>();

    return services;
  }

  private static CosmosClient CreateClient(CosmosStoreOptions options)
  {
    var clientOptions = new CosmosClientOptions
    {
      UseSystemTextJsonSerializerWithOptions = CosmosDocumentStore.SerializerOptions,
      ApplicationName = "MyPassKeys",
    };

    if (!string.IsNullOrWhiteSpace(options.ConnectionString))
    {
      if (options.UseLocalEmulator)
        ConfigureForLocalEmulator(clientOptions, EndpointOf(options.ConnectionString));
      return new CosmosClient(options.ConnectionString, clientOptions);
    }

    if (!string.IsNullOrWhiteSpace(options.AccountEndpoint))
    {
      if (options.UseLocalEmulator)
        throw new InvalidOperationException("Cosmos:UseLocalEmulator requires a connection string (the emulator has no Entra ID).");
      // Keyless: managed identity in Azure, developer credentials (az login, IDE) locally.
      return new CosmosClient(options.AccountEndpoint, new DefaultAzureCredential(), clientOptions);
    }

    throw new InvalidOperationException(
      "Cosmos DB is not configured. Set Cosmos:ConnectionString (or ConnectionStrings:Cosmos), " +
      "or Cosmos:AccountEndpoint for managed-identity auth.");
  }

  /// <summary>
  /// The emulator serves a self-signed certificate and advertises internal addresses, so it needs
  /// Gateway mode, endpoint pinning and a relaxed certificate check. That check is security-relevant,
  /// so it is refused for anything but a loopback endpoint — it can never apply to a real account.
  /// </summary>
  private static void ConfigureForLocalEmulator(CosmosClientOptions clientOptions, Uri endpoint)
  {
    if (!endpoint.IsLoopback)
      throw new InvalidOperationException(
        $"Cosmos:UseLocalEmulator is only allowed for a localhost endpoint, not '{endpoint.Host}'.");

    clientOptions.ConnectionMode = ConnectionMode.Gateway;
    clientOptions.LimitToEndpoint = true;
    clientOptions.HttpClientFactory = () => new HttpClient(new HttpClientHandler
    {
      ServerCertificateCustomValidationCallback = HttpClientHandler.DangerousAcceptAnyServerCertificateValidator
    });
  }

  private static Uri EndpointOf(string connectionString)
  {
    foreach (var part in connectionString.Split(';', StringSplitOptions.RemoveEmptyEntries))
    {
      var idx = part.IndexOf('=');
      if (idx > 0 && part[..idx].Trim().Equals("AccountEndpoint", StringComparison.OrdinalIgnoreCase))
        return new Uri(part[(idx + 1)..].Trim());
    }
    throw new InvalidOperationException("Cosmos connection string has no AccountEndpoint.");
  }
}

/// <summary>
/// Creates the database and the per-type containers (partition key <c>/pk</c>) with their
/// unique-key policies — the Cosmos equivalent of Marten's unique indexes:
/// users <c>(tenant, username)</c>, roles/groups <c>(tenant, name)</c>, tenants global
/// case-insensitive <c>ServerName</c>. Unique keys can only be set when a container is CREATED;
/// an existing container is left as is.
/// </summary>
internal sealed class CosmosStorageInitializer(
  CosmosClient client,
  CosmosStoreOptions options,
  ILogger<CosmosStorageInitializer> logger) : IStorageInitializer
{
  public async Task InitializeAsync(CancellationToken cancellationToken = default)
  {
    var dbResponse = options.DatabaseThroughput is { } ru
      ? await client.CreateDatabaseIfNotExistsAsync(options.Database, ru, cancellationToken: cancellationToken)
      : await client.CreateDatabaseIfNotExistsAsync(options.Database, cancellationToken: cancellationToken);
    var database = dbResponse.Database;

    foreach (var spec in CosmosLayout.All)
    {
      var properties = new ContainerProperties(spec.Name, "/pk");
      if (spec.UniqueKeyPaths.Length > 0)
      {
        var uniqueKey = new UniqueKey();
        foreach (var path in spec.UniqueKeyPaths) uniqueKey.Paths.Add(path);
        properties.UniqueKeyPolicy.UniqueKeys.Add(uniqueKey);
      }

      var response = await database.CreateContainerIfNotExistsAsync(properties, cancellationToken: cancellationToken);
      if (response.StatusCode == System.Net.HttpStatusCode.Created)
        logger.LogInformation("Cosmos DB: created container {Database}/{Container}.", options.Database, spec.Name);
    }
  }
}

/// <summary>
/// Cosmos implementation of <see cref="IRawDocumentStore"/>. Staged documents are upserted one by
/// one on <see cref="SaveChangesAsync"/> — NOT atomic across documents (Cosmos has no
/// cross-container transactions). Safe for its two callers: both passes are idempotent, and the
/// callers record version anchors only after SaveChangesAsync returns, so an interrupted save just
/// leaves some documents un-migrated (and un-anchored) for the next run.
/// </summary>
internal sealed class CosmosRawDocumentStore(CosmosDocumentStore store) : IRawDocumentStore
{
  private readonly List<Func<Task>> _pending = [];

  public Task<List<T>> LoadAllAsync<T>() where T : class => store.QueryAsync<T>(null, null);

  public void Store<T>(T document) where T : class => _pending.Add(() => store.UpsertAsync(document));

  public async Task SaveChangesAsync()
  {
    foreach (var write in _pending) await write();
    _pending.Clear();
  }
}
