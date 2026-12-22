using Microsoft.AspNetCore.HttpOverrides;

namespace MyPassKeys;

/// <summary>
/// The HTTP pipeline shared by every host: forwarded headers, the ambiguous-tenant 409 gate, the
/// host gate, CORS, rate limiting, DPoP authentication/authorization, and every endpoint group
/// (plus the /.well-known endpoints). Hosts add only host-specific bits (e.g. OpenAPI/Scalar).
/// </summary>
public static class MyPassKeysPipeline
{
  public static WebApplication UseMyPassKeysPipeline(this WebApplication app)
  {
    var configuration = app.Configuration;

    // Forward headers from reverse proxies (Cloudflare, Caddy, the Azure Functions host, ...) so
    // RemoteIpAddress reflects the real client IP for rate limiting, not the proxy's IP.
    //
    // SECURITY: Only proxies in ForwardedHeaders:KnownNetworks (CIDR) and
    // ForwardedHeaders:KnownProxies (single IPs) are trusted to set X-Forwarded-*.
    // If these are unset we fall back to loopback only, which means direct callers
    // CANNOT spoof X-Forwarded-For to bypass IP-based rate limiting.
    var forwardedHeadersOptions = new ForwardedHeadersOptions
    {
      ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto | ForwardedHeaders.XForwardedHost,
      // Allow longer chains (Cloudflare -> Caddy -> app) to be parsed.
      ForwardLimit = configuration.GetValue("ForwardedHeaders:ForwardLimit", 2)
    };

    var knownNetworks = configuration.GetSection("ForwardedHeaders:KnownNetworks").Get<string[]>() ?? [];
    var knownProxies = configuration.GetSection("ForwardedHeaders:KnownProxies").Get<string[]>() ?? [];

    if (knownNetworks.Length > 0 || knownProxies.Length > 0)
    {
      forwardedHeadersOptions.KnownIPNetworks.Clear();
      forwardedHeadersOptions.KnownProxies.Clear();

      foreach (var cidr in knownNetworks)
      {
        if (System.Net.IPNetwork.TryParse(cidr, out var network))
          forwardedHeadersOptions.KnownIPNetworks.Add(network);
        else
          throw new InvalidOperationException($"Invalid CIDR in ForwardedHeaders:KnownNetworks: '{cidr}'");
      }

      foreach (var ip in knownProxies)
      {
        if (System.Net.IPAddress.TryParse(ip, out var parsed))
          forwardedHeadersOptions.KnownProxies.Add(parsed);
        else
          throw new InvalidOperationException($"Invalid IP in ForwardedHeaders:KnownProxies: '{ip}'");
      }
    }
    // else: defaults to loopback only — safe out of the box.

    app.UseForwardedHeaders(forwardedHeadersOptions);

    // Ambiguous-tenant gate: tenant resolution throws AmbiguousTenantException when an Origin maps
    // to more than one tenant and no X-Tenant-ID disambiguates it. Convert that to a clean 409 so
    // clients learn they must send X-Tenant-ID (plain text to stay AOT-serialization-safe).
    app.Use(async (context, next) =>
    {
      try
      {
        await next();
      }
      catch (AmbiguousTenantException ex)
      {
        if (!context.Response.HasStarted)
        {
          context.Response.Clear();
          context.Response.StatusCode = StatusCodes.Status409Conflict;
          context.Response.ContentType = "text/plain";
          await context.Response.WriteAsync(ex.Message);
        }
      }
    });

    // Host gate: reject requests whose Host is neither a deployment host (from config) nor a
    // per-tenant custom subdomain (Tenant.Hosts). Protects against Host-header spoofing and
    // catches misconfigured DNS early with a clear 404.
    var deploymentHostSet = (configuration.GetSection("MyPassKeys:DeploymentHosts").Get<string[]>() ?? [])
      .Select(h => h.ToLowerInvariant())
      .ToHashSet();
    app.Use(async (context, next) =>
    {
      var host = context.Request.Host.Value?.ToLowerInvariant();
      if (string.IsNullOrEmpty(host))
      {
        context.Response.StatusCode = StatusCodes.Status400BadRequest;
        return;
      }

      if (deploymentHostSet.Contains(host))
      {
        await next();
        return;
      }

      // Not a deployment host — must match a per-tenant Tenant.Hosts entry.
      var dbService = context.RequestServices.GetRequiredService<IFido2DbService>();
      var tenantByHost = await dbService.GetTenantByHostAsync(host);
      if (tenantByHost is null)
      {
        context.Response.StatusCode = StatusCodes.Status404NotFound;
        return;
      }

      await next();
    });

    // CORS (tenant-aware via TenantCorsPolicyProvider; "AllowFrontend" is the fallback).
    app.UseCors("AllowFrontend");

    app.UseRateLimiter();
    app.UseAuthentication();
    app.UseAuthorization();

    app.MapTenantEndpoints();
    app.MapPortalEndpoints();
    app.MapUserEndpoints();
    app.MapRoleEndpoints();
    app.MapGroupEndpoints();
    app.MapAdminEndpoints();
    app.MapFido2Endpoints();
    app.MapEmailVerificationEndpoints();

    // Debug endpoints decode arbitrary tokens without authentication — never expose them in production.
    if (app.Environment.IsDevelopment())
      app.MapDebugEndpoints();

    // Related Origin Requests — allows cross-origin WebAuthn ceremonies.
    // Browsers fetch this when the rpId differs from the page origin, to check if the origin is allowed.
    // See: https://w3c.github.io/webauthn/#sctn-related-origins
    app.MapGet("/.well-known/webauthn", async (ITenantService tenantService) =>
    {
      var tenant = await tenantService.GetCurrentTenantAsync();
      if (tenant == null)
        return Results.NotFound();

      return Results.Json(new WebAuthnOriginsResponse(tenant.AllowedOrigins));
    });

    // JWKS endpoint — exposes all of the current tenant's public keys so external backends can verify JWTs.
    // Includes both active and retired keys to allow validation of tokens signed before a key rotation.
    app.MapGet("/.well-known/jwks.json", async (ITenantService tenantService) =>
    {
      var tenant = await tenantService.GetCurrentTenantAsync();
      if (tenant == null || tenant.JwtKeys.Count == 0)
        return Results.NotFound();

      var jwks = new JwksResponse(tenant.JwtKeys.Select(k => (object)k.PublicKey));
      return Results.Json(jwks, contentType: "application/json");
    });

    return app;
  }
}
