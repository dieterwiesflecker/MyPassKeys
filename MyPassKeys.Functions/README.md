# MyPassKeys on Azure Functions + Cosmos DB

`MyPassKeys.Functions` runs the **same** MyPassKeys service as the Docker host, but as an Azure
Function App with **Azure Cosmos DB (NoSQL API)** as the document store.

## How it works

The app is an Azure Functions **custom handler**. One catch-all HTTP trigger
(`MyPassKeysHttp/function.json`, route `{*route}`) plus `enableForwardingHttpRequest` in
`host.json` makes the Functions host forward every request, unchanged (method, path, headers,
body), to this ASP.NET Core process on `FUNCTIONS_CUSTOMHANDLER_PORT`.

So the complete `MyPassKeys.Core` pipeline runs as-is:

- DPoP authentication
- tenant-aware CORS
- rate limiting
- the host gate and the ambiguous-tenant 409
- every endpoint and `/.well-known/*`

Nothing is re-implemented per function, so there's no second copy of security logic to keep in sync.

```
MyPassKeys.Core          endpoints, services, integrity, bootstrap, pipeline (shared)
MyPassKeys.Data.Marten   IFido2DbService on Marten/PostgreSQL   → used by MyPassKeys (Docker)
MyPassKeys.Data.Cosmos   IFido2DbService on Azure Cosmos DB     → used by MyPassKeys.Functions
MyPassKeys               Docker/Kestrel host  (Program.cs: AddMyPassKeysCore + AddMartenStore)
MyPassKeys.Functions     Functions host       (Program.cs: AddMyPassKeysCore + AddCosmosStore)
```

**Redis is still required.** It holds challenges, DPoP JTI replay protection, the tenant cache,
version anchors and session cutoffs. In Azure, use Azure Managed Redis or Azure Cache for Redis.

## Cosmos DB layout

The database defaults to `mypasskeys` and has one container per document type, all with partition
key `/pk`. Each document is stored unchanged under `doc` in an envelope `{ id, pk, doc }`, so no
model changes were needed.

| Container       | `pk`               | Unique key (Marten index equivalent)                         |
|-----------------|--------------------|--------------------------------------------------------------|
| `tenants`       | constant `tenant`  | `/serverNameLower`: global, case-insensitive `ServerName`    |
| `users`         | tenant id          | `/doc/username`: `(TenantId, Username)`                      |
| `credentials`   | tenant id          | –                                                            |
| `refreshTokens` | tenant id          | –                                                            |
| `roles`         | tenant id          | `/doc/name`: `(TenantId, Name)`                              |
| `groups`        | tenant id          | `/doc/name`: `(TenantId, Name)`                              |

With `Cosmos:CreateIfNotExists=true` (the default), the database and containers are created at
startup. Unique keys can only be set when a container is created, so if you provision the
containers yourself, use exactly these policies.

## Run locally

```bash
# 1. Redis (from the repo root) and the Cosmos DB emulator
docker compose up -d redis
docker run -d --name cosmos -p 8081:8081 -p 1234:1234 \
  mcr.microsoft.com/cosmosdb/linux/azure-cosmos-emulator:vnext-preview

# 2. Settings (gitignored; the template uses throwaway local values only)
cp MyPassKeys.Functions/local.settings.example.json MyPassKeys.Functions/local.settings.json

# 3. Build and start. func must run from the build output, where host.json sits next to the executable
dotnet build MyPassKeys.Functions
cd MyPassKeys.Functions/bin/Debug/net11.0 && func start --port 7071
```

Then check it: `curl -H "Origin: http://localhost:5173" http://localhost:7071/.well-known/jwks.json`.

- **Separate Redis database:** the template uses Redis `defaultDatabase=1`, so the Functions
  instance doesn't share tenant-cache keys with a Docker instance on the same Redis.
- **Exit code 150 (".NET 11 not found"):** the app host picked up a different .NET install.
  Set `DOTNET_ROOT` to your .NET 11 location before `func start`.
- **Integration tests:** the Cosmos backend's tests run against the emulator
  (`MyPassKeys.Tests/CosmosDbServiceIntegrationTests.cs`). Set `MYPASSKEYS_COSMOS_TEST_CONNECTION`
  to enable them.

## Azure resources

- **Function App**: Linux, runtime stack **Custom Handler** (`FUNCTIONS_WORKER_RUNTIME=custom`).
  Flex Consumption and Premium/Dedicated plans all support custom handlers. On Flex, check the
  runtime list with `az functionapp list-flexconsumption-runtimes --location <region>`.
- **Azure Cosmos DB for NoSQL**: serverless works well for this workload.
- **Redis**: Azure Managed Redis or Azure Cache for Redis.
- **Key Vault** (recommended) for `KeyEncryptionKey`, connection strings and the Resend key, via
  Key Vault references in app settings.

### Keyless Cosmos access (managed identity, recommended)

Set `Cosmos__AccountEndpoint` instead of a connection string. The app then uses
`DefaultAzureCredential`: the managed identity in Azure, and your `az login` / IDE credentials
locally.

Data-plane RBAC cannot create databases or containers, so provision them up front and set
`Cosmos__CreateIfNotExists=false`:

```bash
ACC=<cosmos-account>; RG=<resource-group>; DB=mypasskeys
az cosmosdb sql database create -a $ACC -g $RG -n $DB
for c in credentials refreshTokens; do
  az cosmosdb sql container create -a $ACC -g $RG -d $DB -n $c --partition-key-path /pk
done
az cosmosdb sql container create -a $ACC -g $RG -d $DB -n tenants --partition-key-path /pk \
  --unique-key-policy '{"uniqueKeys":[{"paths":["/serverNameLower"]}]}'
az cosmosdb sql container create -a $ACC -g $RG -d $DB -n users --partition-key-path /pk \
  --unique-key-policy '{"uniqueKeys":[{"paths":["/doc/username"]}]}'
for c in roles groups; do
  az cosmosdb sql container create -a $ACC -g $RG -d $DB -n $c --partition-key-path /pk \
    --unique-key-policy '{"uniqueKeys":[{"paths":["/doc/name"]}]}'
done

# Grant the Function App's managed identity "Cosmos DB Built-in Data Contributor"
PRINCIPAL=$(az functionapp identity show -n <function-app> -g $RG --query principalId -o tsv)
az cosmosdb sql role assignment create -a $ACC -g $RG --scope "/" --principal-id $PRINCIPAL \
  --role-definition-id 00000000-0000-0000-0000-000000000002
```

### App settings

These are the same keys as the Docker host (see `docs/claude/config-infra.md`). Use `__` as the
section separator.

| Setting | Notes |
|---|---|
| `FUNCTIONS_WORKER_RUNTIME` | `custom` |
| `ConnectionStrings__Redis` | e.g. `<name>.<region>.redis.azure.net:10000,password=...,ssl=True,abortConnect=False` |
| `Cosmos__AccountEndpoint` *or* `Cosmos__ConnectionString` | Endpoint = managed identity (recommended); connection string = key auth |
| `Cosmos__Database`, `Cosmos__CreateIfNotExists` | defaults `mypasskeys`, `true` |
| `MyPassKeys__KeyEncryptionKey` | **required**, base64 32 bytes. Keep it in Key Vault; never in the DB |
| `MyPassKeys__PreviousKeyEncryptionKeys__0` | only during a KEK rotation |
| `MyPassKeys__DeploymentHosts__0` (`__1`, …) | the Function App hostname (`<app>.azurewebsites.net`) and any custom domain |
| `MyPassKeys__IssuerBaseUrl` | e.g. `https://auth.example.com`. Resource servers reconstruct issuers from it |
| `MyPassKeys__BootstrapManagementOrigins__0` | admin-portal origin (first startup only) |
| `MyPassKeys__BootstrapManagementIssuer` / `...Audience` | optional, first startup only |
| `Tenant__BootstrapOwnerEmail` | always holds `tenantadmin` in the management tenant |
| `Resend__ApiKey`, `Resend__FromEmail` | verification-code email |

## Deploy

The app is published **self-contained for linux-x64**, because custom-handler workers don't ship
the .NET 11 runtime. `host.json` starts the `MyPassKeys.Functions` executable directly.

```bash
dotnet publish MyPassKeys.Functions -c Release -r linux-x64 --self-contained -o publish/functions
cd publish/functions && func azure functionapp publish <function-app>
```

`local.settings.json` is never published.

## KEK rotation

This follows the same verify-before-retire procedure as `deploy.sh rotate-kek` / `retire-kek` on
the Docker host, done through app settings. Ideally they are Key Vault references.

1. Set `MyPassKeys__PreviousKeyEncryptionKeys__0` to the current KEK.
2. Set `MyPassKeys__KeyEncryptionKey` to a new key (`openssl rand -base64 32`).
3. Restart the app. The startup migrations re-encrypt and re-seal everything under the new KEK.
4. Call `POST /maintenance/rekey` as a management-tenant `tenantadmin`. Repeat until the response
   shows `fullyOnCurrentKey: true`.
5. Only then remove `MyPassKeys__PreviousKeyEncryptionKeys__0` and restart.

## Differences from the Docker host

- **Admin routes move to `/maintenance/*`.** The Functions host reserves every route under
  `/admin` for its own API, so `POST /admin/rekey` is served at **`POST /maintenance/rekey`**. This
  is set by `MyPassKeys:AdminRoutePrefix` in `appsettings.json`. Point the portal's rekey call
  there.
- **Rate limits are per instance.** The limiter is in-memory, so a scaled-out app allows N× the
  configured rate. The client IP comes from `X-Forwarded-For`, which only the local Functions host
  (loopback) is trusted to set.
- **Startup work runs on every cold start, on every instance.** The bootstrap reads all six
  document types for the integrity migration on each start. The unique keys make concurrent
  first-start seeding safe: a racing instance gets a 409, fails, and restarts.
  Use an always-ready instance (Flex) or a Premium plan to keep cold starts rare.
- **Hourly key management only runs while an instance is warm.** `BackgroundKeyManagementService`
  rotates and cleans up keys on a timer inside the process. With scale-to-zero it runs whenever an
  instance is up, so keep one always-ready instance if you rely on `KeyRotationIntervalInDays`.
  `/tenants/{id}/rotate-key` works regardless.
- **No multi-document transactions.** Cosmos only batches within one partition of one container.
  Cascades (deleting a user, group or tenant) run document by document: dependents first, the
  owner last, each anchored after its own write. An interrupted cascade is safe to retry.
- **Backup restores.** As with Postgres, start once with `MyPassKeys__ResetVersionAnchors=true`
  after restoring a Cosmos backup, or point-in-time restore. Then remove the setting.
