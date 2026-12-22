using StackExchange.Redis;

namespace MyPassKeys;

/// <summary>
/// Startup bootstrap + invariants, shared by every host. Runs on EVERY startup and is idempotent:
/// storage initialization, the integrity-seal migration (MUST stay before any verifying read),
/// management-tenant seed, built-in role backfill, signing-key encrypt-at-rest migration, and the
/// bootstrap-owner invariant. See docs/claude/multitenancy.md → "Bootstrap + startup invariant".
/// </summary>
public static class MyPassKeysBootstrap
{
  public static async Task RunAsync(WebApplication app)
  {
    // Storage preparation first (e.g. Cosmos DB database/containers). Marten registers none.
    foreach (var initializer in app.Services.GetServices<IStorageInitializer>())
      await initializer.InitializeAsync();

    using var bootstrapScope = app.Services.CreateScope();
    var bootstrapDb = bootstrapScope.ServiceProvider.GetRequiredService<IFido2DbService>();
    var bootstrapRedis = bootstrapScope.ServiceProvider.GetRequiredService<IConnectionMultiplexer>();
    var bootstrapKeyProtector = bootstrapScope.ServiceProvider.GetRequiredService<IKeyProtector>();
    var bootstrapIntegrity = bootstrapScope.ServiceProvider.GetRequiredService<IDocumentIntegrity>();
    var bootstrapAnchors = bootstrapScope.ServiceProvider.GetRequiredService<IVersionAnchor>();
    // One-shot escape hatch for deliberate Postgres restores: skip anchor CHECKS this startup and
    // re-adopt the restored versions as the new baseline. Remove the flag again afterwards.
    var resetAnchors = app.Configuration.GetValue("MyPassKeys:ResetVersionAnchors", false);
    if (resetAnchors)
      app.Logger.LogWarning(
        "MyPassKeys:ResetVersionAnchors is set — version anchors are being re-adopted from the " +
        "database WITHOUT rollback checks. Remove this flag after this startup.");

    // --- Integrity-seal migration (MUST run before any verifying read below) ---
    // Uses the raw (unverified) document store because IFido2DbService reads verify seals — legacy
    // documents don't have one yet. Idempotent: seals unsealed documents (legacy, pre-integrity),
    // re-seals valid previous-KEK seals after verifying them, and deliberately SKIPS documents
    // whose seal fails verification (re-sealing would bless tampering — they keep failing at
    // read time, which is the alarm). After the very first migration the "sealed" count must
    // stay 0; a nonzero count later means something wrote to the DB behind the app's back.
    {
      var rawStore = bootstrapScope.ServiceProvider.GetRequiredService<IRawDocumentStore>();
      var sealedTenants = new List<Tenant>();

      var anchorQueue = new List<object>();

      async Task SealAllAsync<T>() where T : class
      {
        int sealedCount = 0, rekeyed = 0, tampered = 0, rolledBack = 0;
        foreach (var doc in await rawStore.LoadAllAsync<T>())
        {
          bool changed;
          if (!bootstrapIntegrity.HasSeal(doc))
          {
            bootstrapIntegrity.Seal(doc);
            rawStore.Store(doc);
            sealedCount++;
            changed = true;
          }
          else
          {
            try { bootstrapIntegrity.Verify(doc); }
            catch (DocumentTamperedException ex)
            {
              tampered++;
              app.Logger.LogCritical(ex, "Integrity migration: tampered document left untouched.");
              continue;
            }

            // Anchor check: a validly-sealed document may still be a restored OLDER copy. With
            // ResetVersionAnchors set, skip the check and re-adopt (deliberate backup restore).
            if (!resetAnchors)
            {
              try { await bootstrapAnchors.CheckAsync(doc); }
              catch (DocumentTamperedException ex)
              {
                rolledBack++;
                app.Logger.LogCritical(ex, "Integrity migration: rolled-back document left untouched.");
                continue;
              }
            }

            changed = !bootstrapIntegrity.IsSealedWithCurrentKey(doc);
            if (changed)
            {
              bootstrapIntegrity.Seal(doc);
              rawStore.Store(doc);
              rekeyed++;
            }
          }
          // Anchors are recorded after SaveChanges — never anchor a version that wasn't persisted.
          anchorQueue.Add(doc);
          if (changed && doc is Tenant t)
            sealedTenants.Add(t);
        }
        if (sealedCount > 0)
          app.Logger.LogWarning("Integrity migration: sealed {Count} previously-unsealed {Type} document(s).", sealedCount, typeof(T).Name);
        if (rekeyed > 0)
          app.Logger.LogInformation("Integrity migration: re-sealed {Count} {Type} document(s) under the current key.", rekeyed, typeof(T).Name);
        if (tampered > 0)
          app.Logger.LogCritical("Integrity migration: {Count} {Type} document(s) FAILED verification — investigate immediately.", tampered, typeof(T).Name);
        if (rolledBack > 0)
          app.Logger.LogCritical("Integrity migration: {Count} {Type} document(s) FAILED the rollback check — investigate immediately.", rolledBack, typeof(T).Name);
      }

      await SealAllAsync<Tenant>();
      await SealAllAsync<Fido2AppUser>();
      await SealAllAsync<Fido2StoredCredential>();
      await SealAllAsync<TenantRole>();
      await SealAllAsync<TenantGroup>();
      await SealAllAsync<Fido2RefreshToken>();
      await rawStore.SaveChangesAsync();

      foreach (var doc in anchorQueue)
        await bootstrapAnchors.RecordAsync(doc);

      // Drop cached copies of re-sealed tenants so no unsealed copy outlives the migration.
      foreach (var t in sealedTenants)
        await TenantEndpoints.InvalidateTenantCacheAsync(bootstrapRedis, t);
    }
    var deploymentHosts = app.Configuration.GetSection("MyPassKeys:DeploymentHosts").Get<string[]>() ?? [];

    if (deploymentHosts.Length == 0)
      throw new InvalidOperationException(
        "MyPassKeys:DeploymentHosts must be configured with at least one hostname (e.g. ['auth.example.com', 'localhost:5205']).");

    var management = await bootstrapDb.GetManagementTenantAsync();
    if (management is null)
    {
      var bootstrapOrigins = (app.Configuration.GetSection("MyPassKeys:BootstrapManagementOrigins").Get<string[]>() ?? [])
        .Where(o => !string.IsNullOrWhiteSpace(o))
        .Select(o => o.TrimEnd('/'))
        .Distinct(StringComparer.OrdinalIgnoreCase)
        .ToArray();
      management = new Tenant
      {
        IsManagementTenant = true,
        // Invite-only by default: the admin portal must not accept anonymous self-registration.
        // Doesn't lock out the operator — the bootstrap-owner invariant below pre-creates that user
        // (the pre-created user IS the invite), so they still attach their first passkey normally.
        RegistrationMode = RegistrationModes.InviteOnly,
        Hosts = [],
        // Slugs to the "passkeysapp" app-role namespace (app.passkeysapp) via TenantRoleModel.AppRoleName.
        ServerName = app.Configuration["MyPassKeys:BootstrapServerName"] ?? "PasskeysApp",
        AllowedOrigins = bootstrapOrigins,
        // Env vars set to an empty string (e.g. ${BOOTSTRAP_MANAGEMENT_AUDIENCE:-} in compose.prod.yaml)
        // read back as "" rather than null, so treat blank as "not set" and fall back to the derived default.
        JwtIssuer = app.Configuration["MyPassKeys:BootstrapManagementIssuer"] is { } issuer && !string.IsNullOrWhiteSpace(issuer)
                    ? issuer
                    : $"https://{deploymentHosts[0]}",
        JwtAudience = app.Configuration["MyPassKeys:BootstrapManagementAudience"] is { } audience && !string.IsNullOrWhiteSpace(audience)
                      ? audience
                      : $"api://{deploymentHosts[0]}",
        JwtKeys = [TenantEndpoints.CreateKeyEntry(bootstrapKeyProtector)]
      };
      await bootstrapDb.UpsertTenantAsync(management);
      foreach (var role in TenantRoleModel.BuiltInRoles(management))
        await bootstrapDb.UpsertRoleForTenantAsync(management.Id, role);
      await bootstrapRedis.GetDatabase().KeyDeleteAsync("Tenant:management");

      app.Logger.LogInformation(
        "Seeded management tenant {TenantId}. Reachable via {Origins}.",
        management.Id,
        bootstrapOrigins.Length == 0 ? "(no origins configured — set MyPassKeys:BootstrapManagementOrigins)" : string.Join(", ", bootstrapOrigins));
    }

    // Backfill: every existing tenant gets the built-in role catalog (idempotent, no-op on a
    // freshly-created tenant since we just seeded its roles above). For a built-in role that
    // already exists we reconcile its permission set — union in any newly-introduced canonical
    // permissions (e.g. adding 'roles:read' to useradmin) without removing extras an admin added.
    foreach (var t in await bootstrapDb.GetAllTenantsAsync())
    {
      var existingRoles = (await bootstrapDb.GetRolesForTenantAsync(t.Id)).ToDictionary(r => r.Name);
      foreach (var role in TenantRoleModel.BuiltInRoles(t))
      {
        if (!existingRoles.TryGetValue(role.Name, out var existing))
        {
          await bootstrapDb.UpsertRoleForTenantAsync(t.Id, role);
          continue;
        }

        var missing = role.Permissions.Except(existing.Permissions).ToList();
        if (missing.Count > 0)
        {
          existing.Permissions = existing.Permissions.Concat(missing).ToList();
          existing.UpdatedAt = DateTime.UtcNow;
          await bootstrapDb.UpsertRoleForTenantAsync(t.Id, existing);
        }
      }
    }

    // Encrypt-at-rest migration (idempotent, runs every startup): re-encrypt any signing key
    // stored as plaintext (pre-encryption deployments) or under a previous KEK
    // (MyPassKeys:PreviousKeyEncryptionKeys during KEK rotation) with the current KEK. The Redis
    // tenant cache is invalidated so no plaintext copy outlives the migration by more than a read.
    foreach (var t in await bootstrapDb.GetAllTenantsAsync())
    {
      var reEncrypted = 0;
      foreach (var entry in t.JwtKeys)
      {
        if (bootstrapKeyProtector.IsProtectedWithCurrentKey(entry.PrivateKey)) continue;
        entry.PrivateKey = bootstrapKeyProtector.Protect(
          bootstrapKeyProtector.Unprotect(entry.PrivateKey, entry.Kid), entry.Kid);
        reEncrypted++;
      }
      if (reEncrypted > 0)
      {
        await bootstrapDb.UpsertTenantAsync(t);
        await TenantEndpoints.InvalidateTenantCacheAsync(bootstrapRedis, t);
        app.Logger.LogInformation(
          "Encrypted {Count} signing key(s) at rest for tenant {TenantId}.", reEncrypted, t.Id);
      }
    }

    // Invariant: the configured bootstrap owner is a tenantadmin in the management tenant. The
    // user record may not exist yet (they haven't registered a passkey) — we create a stub so the
    // FIDO2 registration flow finds an invite-style record on first login. Without this, a fresh
    // deployment has no way back in after a misconfiguration.
    var bootstrapEmail = app.Configuration["Tenant:BootstrapOwnerEmail"]?.NormalizeUsername();
    if (!string.IsNullOrEmpty(bootstrapEmail))
    {
      var existing = await bootstrapDb.GetUserByUsernameForTenantAsync(management.Id, bootstrapEmail);
      if (existing == null)
      {
        await bootstrapDb.UpsertUserForTenantAsync(management.Id, new Fido2AppUser
        {
          Username = bootstrapEmail,
          DisplayName = bootstrapEmail,
          Roles = [BuiltInTenantRoles.TenantAdmin]
        });
        app.Logger.LogInformation(
          "Bootstrap: seeded tenantadmin user {Email} in management tenant {TenantId}.",
          bootstrapEmail, management.Id);
      }
      else if (!TenantRoleModel.IsTenantAdmin(existing.Roles))
      {
        existing.Roles.Add(BuiltInTenantRoles.TenantAdmin);
        await bootstrapDb.UpsertUserForTenantAsync(management.Id, existing);
        app.Logger.LogInformation(
          "Bootstrap: promoted existing user {Email} to tenantadmin in management tenant {TenantId}.",
          bootstrapEmail, management.Id);
      }
    }
  }
}
