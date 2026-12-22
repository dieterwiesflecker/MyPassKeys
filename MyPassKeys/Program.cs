using MyPassKeys;
using Scalar.AspNetCore;

// Docker / Kestrel host: MyPassKeys.Core on the Marten (PostgreSQL) backend. Everything that is not
// host-specific — services, bootstrap, middleware, endpoints — lives in MyPassKeys.Core and is
// shared with the Azure Functions host (MyPassKeys.Functions, Cosmos DB backend).
var builder = WebApplication.CreateSlimBuilder(args);

// CreateSlimBuilder (unlike CreateBuilder) does not add the user-secrets provider, so wire it up
// in Development. This gives local developers a repo-safe place to override committed defaults with
// personal values (e.g. Tenant:BootstrapOwnerEmail = your own email) without editing appsettings.json:
//   dotnet user-secrets set "Tenant:BootstrapOwnerEmail" "you@example.com"
// The UserSecretsId lives in MyPassKeys.csproj. Never used in Production.
if (builder.Environment.IsDevelopment())
  builder.Configuration.AddUserSecrets<Program>(optional: true);

builder.Logging.AddConfiguration(builder.Configuration.GetSection("Logging"));
builder.Logging.AddConsole();

// Learn more about configuring OpenAPI at https://aka.ms/aspnet/openapi
builder.Services.AddOpenApi();

builder.AddMyPassKeysCore();
builder.Services.AddMartenStore(builder.Configuration);

var app = builder.Build();

await MyPassKeysBootstrap.RunAsync(app);

app.UseMyPassKeysPipeline();

if (app.Environment.IsDevelopment())
{
  app.MapOpenApi();
  app.MapScalarApiReference(); // -> http://localhost:5205/scalar/v1
}

app.Run();
