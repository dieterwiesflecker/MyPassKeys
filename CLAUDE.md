# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Build & Run Commands

```bash
# Build
dotnet build MyPassKeys/MyPassKeys.csproj

# Run tests
dotnet test MyPassKeys.Tests/MyPassKeys.Tests.csproj

# Run a single test
dotnet test MyPassKeys.Tests/MyPassKeys.Tests.csproj --filter "FullyQualifiedName~TestMethodName"

# Run the Cosmos backend integration tests (needs the Cosmos DB emulator, see MyPassKeys.Functions/README.md)
MYPASSKEYS_COSMOS_TEST_CONNECTION="AccountEndpoint=http://localhost:8081/;AccountKey=..." dotnet test MyPassKeys.Tests/MyPassKeys.Tests.csproj --filter "FullyQualifiedName~CosmosDbServiceIntegrationTests"

# Run the Azure Functions host locally (Cosmos emulator + Redis; copy local.settings.example.json → local.settings.json first)
dotnet build MyPassKeys.Functions && (cd MyPassKeys.Functions/bin/Debug/net11.0 && func start --port 7071)

# Run all services via Docker Compose
docker-compose -f compose.yaml up

# Run .NET app standalone (requires PostgreSQL + Redis)
dotnet run --project MyPassKeys/

# Production deploy (builds image locally, ships to remote server via SSH, configures Caddy)
./deploy.sh
```

## Dependencies

- **`Microsoft.OpenApi` is on the 3.x line** (pinned as a direct `PackageReference`, currently 3.11.0). ASP.NET Core 11 (`Microsoft.AspNetCore.OpenApi` 11.0.x) depends on Microsoft.OpenApi 3.x and its bundled XML-comment source generator targets the 3.x API, so the project moved off the former 2.x pin when it upgraded to .NET 11. That 2.x pin existed only to override a vulnerable transitive 2.0.0 (advisory GHSA-v5pm-xwqc-g5wc, patched in 2.7.5) and to stay compatible while ASP.NET Core was still on 2.x — neither applies anymore (the transitive floor is now 3.11.0, and on 2.x the 3.x source generator failed to compile with `CS0200` because `IOpenApiMediaType.Example` became read-only in 3.x). Keep it pinned at or above the ASP.NET Core transitive floor; do NOT downgrade it to 2.x on .NET 11.

## Projects

All code is in namespace `MyPassKeys`. Two hosts share one core and differ only in storage backend:

- **`MyPassKeys.Core`** — everything host- and storage-agnostic: models, all endpoint groups, `TokenService`, DPoP auth, integrity seals/anchors, `TenantService`, and the shared composition: `AddMyPassKeysCore()` (services, `MyPassKeysServiceCollectionExtensions.cs`, also holds `AppJsonSerializerContext`), `MyPassKeysBootstrap.RunAsync()` (startup bootstrap + migrations), `UseMyPassKeysPipeline()` (middleware + endpoint mapping + `/.well-known/*`). Put new shared code here.
- **`MyPassKeys.Data.Marten`** — `Fido2MartenDbService` + `AddMartenStore()` (schema/indexes).
- **`MyPassKeys.Data.Cosmos`** — `Fido2CosmosDbService` + `AddCosmosStore()` (Azure Cosmos DB NoSQL; one container per type, envelope `{id, pk, doc}`, unique keys mirror the Marten indexes).
- **`MyPassKeys`** — Docker/Kestrel host: thin `Program.cs` = core + Marten (+ OpenAPI/Scalar in dev). Still holds the inactive EF Core scaffolding.
- **`MyPassKeys.Functions`** — Azure Functions **custom-handler** host: thin `Program.cs` = core + Cosmos. A catch-all HTTP trigger forwards every request to the ASP.NET Core process, so the whole pipeline runs unchanged. Serves the admin endpoints under `/maintenance` (`MyPassKeys:AdminRoutePrefix`) because the Functions host reserves `/admin`. See `MyPassKeys.Functions/README.md`.

**Storage backends must stay behaviorally identical** — when changing `IFido2DbService`, implement it in BOTH `Fido2MartenDbService` and `Fido2CosmosDbService` with the same seal/verify/anchor invariant (see data-integrity.md), and extend `CosmosDbServiceIntegrationTests`.

## Architecture

**Multi-tenant FIDO2/WebAuthn passkey authentication service** with DPoP (Demonstration of Proof-of-Possession) token binding, designed to issue tokens for external tenant applications.

### Services (compose.yaml)
- **MyPassKeys** — ASP.NET Core 11 API (port 8080)
- **db** — PostgreSQL 18 (document store via Marten)
- **redis** — Redis 8 (challenge storage, JTI replay detection, tenant caching)

Production overrides in `compose.prod.yaml`. `deploy.sh` builds the image locally, ships it via SSH, and runs `docker compose -f compose.yaml -f compose.prod.yaml up` on the server behind a reverse proxy (Caddy). See `DEPLOYMENT.md`.

### Asymmetric JWT signing
Tokens signed with per-tenant ECDSA P-256 private keys (ES256). Public keys exposed via `/.well-known/jwks.json` so external tenant backends verify tokens without shared secrets. See [token-signing.md](docs/claude/token-signing.md).

## Detailed reference docs

@docs/claude/multitenancy.md
@docs/claude/auth-security.md
@docs/claude/rbac-groups.md
@docs/claude/data-integrity.md
@docs/claude/token-signing.md
@docs/claude/config-infra.md
