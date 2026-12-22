using MyPassKeys;

// Azure Functions (custom handler) host: MyPassKeys.Core on the Azure Cosmos DB backend.
// The Functions host starts this process and forwards each HTTP request to it; we only have to
// listen on the port it hands us. Everything else is the shared MyPassKeys.Core pipeline.
var builder = WebApplication.CreateSlimBuilder(args);

if (builder.Environment.IsDevelopment())
  builder.Configuration.AddUserSecrets<Program>(optional: true);

builder.Logging.AddConfiguration(builder.Configuration.GetSection("Logging"));
builder.Logging.AddConsole();

// FUNCTIONS_CUSTOMHANDLER_PORT is set by the Functions host. Bind to loopback only: the Functions
// host is the sole caller, and loopback is also what the forwarded-headers middleware trusts by
// default — so X-Forwarded-For from the host yields the real client IP for rate limiting.
var port = Environment.GetEnvironmentVariable("FUNCTIONS_CUSTOMHANDLER_PORT");
if (!string.IsNullOrEmpty(port))
  builder.WebHost.UseUrls($"http://127.0.0.1:{port}");

builder.AddMyPassKeysCore();
builder.Services.AddCosmosStore(builder.Configuration);

var app = builder.Build();

await MyPassKeysBootstrap.RunAsync(app);

app.UseMyPassKeysPipeline();

app.Run();
