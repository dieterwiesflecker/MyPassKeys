using StackExchange.Redis;

namespace MyPassKeys;

/// <summary>
/// Azure Cosmos DB-backed document store — the Cosmos twin of <c>Fido2MartenDbService</c>, with
/// the SAME integrity invariant: every write of a sealed document type is sealed via
/// <see cref="IDocumentIntegrity"/> (bumping its Version) and anchored via
/// <see cref="IVersionAnchor"/> only AFTER the write succeeded; every read verifies the seal AND
/// the version anchor; loaded documents are verified BEFORE being mutated and re-sealed
/// (re-sealing unverified data would bless tampering). Keep both implementations in step.
///
/// Differences from Marten, by design:
/// <list type="bullet">
/// <item>No multi-document transactions: Cosmos only offers transactional batches within ONE
/// partition of ONE container, and cascades here span containers. Multi-document operations run
/// document-by-document in a fail-safe order (dependents first, the owning document last), and
/// each document's anchor is recorded right after its own successful write.</item>
/// <item>Tenant-scoped documents are partitioned by tenant id, so a document id is unique per
/// tenant (Marten: globally). Lookups are always tenant-scoped, so this is never observable —
/// and a credential can never be silently re-homed by an upsert from another tenant.</item>
/// </list>
/// </summary>
public class Fido2CosmosDbService(
  CosmosDocumentStore store,
  IConnectionMultiplexer redis,
  ITenantService tenantService,
  IDocumentIntegrity integrity,
  IVersionAnchor anchors
) : IFido2DbService
{
  private const string P = CosmosLayout.TenantPartition;

  private async Task<Tenant> RequireTenantAsync()
  {
    var tenant = await tenantService.GetCurrentTenantAsync();
    if (tenant == null)
      throw new InvalidOperationException("The current request does not map to a known tenant.");
    return tenant;
  }

  private static string Pk(Guid tenantId) => CosmosLayout.Pk(tenantId);
  private static string S(Guid id) => id.ToString("D");

  /// <summary>Verifies a loaded document's integrity seal and version anchor (null passes through).</summary>
  private async Task<T?> VerifiedAsync<T>(T? doc) where T : class
  {
    if (doc == null) return null;
    integrity.Verify(doc);
    await anchors.CheckAsync(doc);
    return doc;
  }

  /// <summary>Verifies every element of a loaded list.</summary>
  private async Task<List<T>> VerifiedAsync<T>(List<T> docs) where T : class
  {
    foreach (var doc in docs)
    {
      integrity.Verify(doc);
      await anchors.CheckAsync(doc);
    }
    return docs;
  }

  /// <summary>Seal → write → anchor. The anchor is recorded only after the write succeeded.</summary>
  private async Task SealAndWriteAsync<T>(T doc) where T : class
  {
    integrity.Seal(doc);
    await store.UpsertAsync(doc);
    await anchors.RecordAsync(doc);
  }

  // --- Users ---------------------------------------------------------------------------------

  public async Task<Fido2AppUser?> GetUserByUsernameAsync(string username)
  {
    var tenant = await RequireTenantAsync();
    return await GetUserByUsernameForTenantAsync(tenant.Id, username);
  }

  public async Task<Fido2AppUser?> GetUserByIdAsync(Guid userId)
  {
    var tenant = await RequireTenantAsync();
    return await GetUserByIdForTenantAsync(tenant.Id, userId);
  }

  public async Task UpsertUserAsync(Fido2AppUser user)
  {
    var tenant = await RequireTenantAsync();
    await UpsertUserForTenantAsync(tenant.Id, user);
  }

  public async Task<List<Fido2AppUser>> GetUsersAsync()
  {
    var tenant = await RequireTenantAsync();
    return await GetUsersForTenantAsync(tenant.Id);
  }

  public async Task DeleteUserAsync(Guid userId)
  {
    var tenant = await RequireTenantAsync();
    await DeleteUserForTenantAsync(tenant.Id, userId);
  }

  public async Task<List<Fido2AppUser>> GetUsersForTenantAsync(Guid tenantId) =>
    await VerifiedAsync(await store.QueryAsync<Fido2AppUser>(null, Pk(tenantId)));

  public async Task<Fido2AppUser?> GetUserByIdForTenantAsync(Guid tenantId, Guid userId) =>
    await VerifiedAsync(await store.ReadAsync<Fido2AppUser>(S(userId), Pk(tenantId)));

  public async Task<Fido2AppUser?> GetUserByUsernameForTenantAsync(Guid tenantId, string username) =>
    await VerifiedAsync(await store.QueryFirstAsync<Fido2AppUser>(
      "c.doc.username = @u", Pk(tenantId), ("@u", username.NormalizeUsername())));

  public async Task UpsertUserForTenantAsync(Guid tenantId, Fido2AppUser user)
  {
    user.TenantId = tenantId;
    await SealAndWriteAsync(user);
  }

  public async Task DeleteUserForTenantAsync(Guid tenantId, Guid userId)
  {
    var pk = Pk(tenantId);
    // Dependents first, the user last: an interrupted delete leaves a user without credentials /
    // sessions (harmless, retryable) — never orphaned credentials pointing at a missing user.
    await store.DeleteWhereAsync<Fido2StoredCredential>("c.doc.userId = @uid", pk, ("@uid", S(userId)));
    await store.DeleteWhereAsync<Fido2RefreshToken>("c.doc.userId = @uid", pk, ("@uid", S(userId)));

    var groups = await VerifiedAsync(await store.QueryAsync<TenantGroup>(
      "ARRAY_CONTAINS(c.doc.memberUserIds, @uid)", pk, ("@uid", S(userId))));
    foreach (var group in groups)
    {
      group.MemberUserIds.Remove(userId);
      group.UpdatedAt = DateTime.UtcNow;
      await SealAndWriteAsync(group);
    }

    await store.DeleteAsync<Fido2AppUser>(S(userId), pk);
  }

  public async Task<List<Fido2AppUser>> GetMembershipsByUsernameAsync(string username) =>
    // Cross-partition by design: a person's memberships are their per-tenant user records.
    await VerifiedAsync(await store.QueryAsync<Fido2AppUser>(
      "c.doc.username = @u", null, ("@u", username.NormalizeUsername())));

  // --- Credentials ---------------------------------------------------------------------------

  public async Task<List<Fido2StoredCredential>> GetCredentialsByUserIdAsync(Guid userId)
  {
    var tenant = await RequireTenantAsync();
    return await GetCredentialsByUserIdForTenantAsync(tenant.Id, userId);
  }

  public Task<Fido2StoredCredential?> GetCredentialByIdAsync(byte[] credentialId) =>
    GetCredentialByIdAsync(credentialId.ToBase64Url());

  public async Task<Fido2StoredCredential?> GetCredentialByIdAsync(string credentialId)
  {
    var tenant = await RequireTenantAsync();
    // Point read inside the current tenant's partition — inherently tenant-scoped.
    return await VerifiedAsync(await store.ReadAsync<Fido2StoredCredential>(credentialId, Pk(tenant.Id)));
  }

  public async Task UpsertCredentialAsync(Fido2StoredCredential credential)
  {
    var tenant = await RequireTenantAsync();
    await UpsertCredentialForTenantAsync(tenant.Id, credential);
  }

  public async Task<Fido2StoredCredential?> GetCredentialByIdForTenantsAsync(string credentialId, IReadOnlyCollection<Guid> tenantIds)
  {
    if (tenantIds.Count == 0) return null;
    return await VerifiedAsync(await store.QueryFirstAsync<Fido2StoredCredential>(
      "c.id = @id AND ARRAY_CONTAINS(@tenants, c.pk)", null,
      ("@id", credentialId), ("@tenants", tenantIds.Select(S).ToArray())));
  }

  public async Task<List<Fido2StoredCredential>> GetCredentialsByUserIdForTenantAsync(Guid tenantId, Guid userId) =>
    await VerifiedAsync(await store.QueryAsync<Fido2StoredCredential>(
      "c.doc.userId = @uid", Pk(tenantId), ("@uid", S(userId))));

  public async Task UpsertCredentialForTenantAsync(Guid tenantId, Fido2StoredCredential credential)
  {
    credential.TenantId = tenantId;
    await SealAndWriteAsync(credential);
  }

  // --- Challenges (Redis, identical to the Marten backend) -----------------------------------

  public async Task StoreChallengeAsync(string username, string challenge)
  {
    var tenant = await RequireTenantAsync();
    var db = redis.GetDatabase();
    await db.StringSetAsync($"Challenge:{tenant.Id}:{username.NormalizeUsername()}", challenge, TimeSpan.FromMinutes(3));
  }

  public async Task<string?> GetChallengeAsync(string username)
  {
    var tenant = await RequireTenantAsync();
    var db = redis.GetDatabase();
    var value = await db.StringGetDeleteAsync($"Challenge:{tenant.Id}:{username.NormalizeUsername()}");
    return value.HasValue ? value.ToString() : null;
  }

  // --- Tenants -------------------------------------------------------------------------------

  public async Task<Tenant?> GetTenantByHostAsync(string? host)
  {
    if (string.IsNullOrEmpty(host)) return null;
    return await VerifiedAsync(await store.QueryFirstAsync<Tenant>(
      "ARRAY_CONTAINS(c.doc.hosts, @host)", P, ("@host", host.ToLowerInvariant())));
  }

  public async Task<List<Tenant>> GetTenantsByOriginAsync(string? origin)
  {
    if (string.IsNullOrEmpty(origin)) return [];
    return await VerifiedAsync(await store.QueryAsync<Tenant>(
      "ARRAY_CONTAINS(c.doc.allowedOrigins, @origin)", P, ("@origin", origin.TrimEnd('/'))));
  }

  public async Task<Tenant?> GetManagementTenantAsync() =>
    await VerifiedAsync(await store.QueryFirstAsync<Tenant>("c.doc.isManagementTenant = true", P));

  public async Task<Tenant?> GetTenantByIdAsync(Guid tenantId) =>
    await VerifiedAsync(await store.ReadAsync<Tenant>(S(tenantId), P));

  public async Task<Tenant?> GetTenantByServerNameAsync(string serverName) =>
    await VerifiedAsync(await store.QueryFirstAsync<Tenant>(
      "c.serverNameLower = @name", P, ("@name", serverName.Trim().ToLowerInvariant())));

  public async Task<Tenant?> GetTenantByIssuerAsync(string issuer)
  {
    if (string.IsNullOrEmpty(issuer)) return null;
    return await VerifiedAsync(await store.QueryFirstAsync<Tenant>("c.doc.jwtIssuer = @iss", P, ("@iss", issuer)));
  }

  public Task UpsertTenantAsync(Tenant tenant) => SealAndWriteAsync(tenant);

  public async Task DeleteTenantAsync(Guid tenantId)
  {
    // Cascade: every document scoped to this tenant, then the tenant itself (last, so an
    // interrupted delete is retryable — the tenant still exists to be deleted again). Version
    // anchors of deleted documents are left behind on purpose — ids are never reused.
    var pk = Pk(tenantId);
    await store.DeleteWhereAsync<Fido2StoredCredential>("true", pk);
    await store.DeleteWhereAsync<Fido2RefreshToken>("true", pk);
    await store.DeleteWhereAsync<Fido2AppUser>("true", pk);
    await store.DeleteWhereAsync<TenantRole>("true", pk);
    await store.DeleteWhereAsync<TenantGroup>("true", pk);
    await store.DeleteAsync<Tenant>(S(tenantId), P);
  }

  public async Task<List<Tenant>> GetAllTenantsAsync() =>
    await VerifiedAsync(await store.QueryAsync<Tenant>(null, P));

  public async Task<List<Tenant>> GetTenantsByIdsAsync(IEnumerable<Guid> tenantIds)
  {
    var ids = tenantIds.Distinct().Select(S).ToArray();
    if (ids.Length == 0) return [];
    return await VerifiedAsync(await store.QueryAsync<Tenant>("ARRAY_CONTAINS(@ids, c.id)", P, ("@ids", ids)));
  }

  // --- Refresh tokens ------------------------------------------------------------------------

  public async Task<Fido2RefreshToken?> GetRefreshTokenAsync(string token)
  {
    var tenant = await RequireTenantAsync();
    return await VerifiedAsync(await store.QueryFirstAsync<Fido2RefreshToken>(
      "c.doc.token = @t", Pk(tenant.Id), ("@t", token)));
  }

  public async Task UpsertRefreshTokenAsync(Fido2RefreshToken token)
  {
    var tenant = await RequireTenantAsync();
    token.TenantId = tenant.Id;
    await SealAndWriteAsync(token);
  }

  public async Task RevokeUserRefreshTokensAsync(Guid userId)
  {
    var tenant = await RequireTenantAsync();
    await RevokeUserRefreshTokensForTenantAsync(tenant.Id, userId);
  }

  public async Task RevokeAllRefreshTokensAsync(Guid tenantId)
  {
    // Loaded, verified and re-sealed document-by-document (never a partial update): IsRevoked /
    // RevokedAt are covered by the integrity seal.
    var tokens = await VerifiedAsync(await store.QueryAsync<Fido2RefreshToken>(
      "c.doc.isRevoked = false", Pk(tenantId)));
    await RevokeAllAsync(tokens);
  }

  public async Task RevokeUserRefreshTokensForTenantAsync(Guid tenantId, Guid userId)
  {
    var tokens = await VerifiedAsync(await store.QueryAsync<Fido2RefreshToken>(
      "c.doc.userId = @uid AND c.doc.isRevoked = false", Pk(tenantId), ("@uid", S(userId))));
    await RevokeAllAsync(tokens);
  }

  /// <summary>Revokes already-verified refresh tokens; each is anchored after its own write.</summary>
  private async Task RevokeAllAsync(List<Fido2RefreshToken> tokens)
  {
    var now = DateTime.UtcNow;
    foreach (var token in tokens)
    {
      token.IsRevoked = true;
      token.RevokedAt = now;
      await SealAndWriteAsync(token);
    }
  }

  // --- Roles ---------------------------------------------------------------------------------

  public async Task<List<TenantRole>> GetRolesAsync()
  {
    var tenant = await RequireTenantAsync();
    return await GetRolesForTenantAsync(tenant.Id);
  }

  public async Task<TenantRole?> GetRoleByIdAsync(Guid roleId)
  {
    var tenant = await RequireTenantAsync();
    return await GetRoleByIdForTenantAsync(tenant.Id, roleId);
  }

  public async Task<TenantRole?> GetRoleByNameAsync(string name)
  {
    var tenant = await RequireTenantAsync();
    return await GetRoleByNameForTenantAsync(tenant.Id, name);
  }

  public async Task UpsertRoleAsync(TenantRole role)
  {
    var tenant = await RequireTenantAsync();
    await UpsertRoleForTenantAsync(tenant.Id, role);
  }

  public async Task UpsertRoleForTenantAsync(Guid tenantId, TenantRole role)
  {
    role.TenantId = tenantId;
    await SealAndWriteAsync(role);
  }

  public async Task DeleteRoleAsync(Guid roleId)
  {
    var tenant = await RequireTenantAsync();
    await DeleteRoleForTenantAsync(tenant.Id, roleId);
  }

  public async Task RemoveRoleFromAllUsersAsync(string roleName)
  {
    var tenant = await RequireTenantAsync();
    await RemoveRoleFromAllUsersForTenantAsync(tenant.Id, roleName);
  }

  public async Task<List<TenantRole>> GetRolesForTenantAsync(Guid tenantId) =>
    await VerifiedAsync(await store.QueryAsync<TenantRole>(null, Pk(tenantId)));

  public async Task<TenantRole?> GetRoleByIdForTenantAsync(Guid tenantId, Guid roleId) =>
    await VerifiedAsync(await store.ReadAsync<TenantRole>(S(roleId), Pk(tenantId)));

  public async Task<TenantRole?> GetRoleByNameForTenantAsync(Guid tenantId, string name) =>
    await VerifiedAsync(await store.QueryFirstAsync<TenantRole>("c.doc.name = @n", Pk(tenantId), ("@n", name)));

  public Task DeleteRoleForTenantAsync(Guid tenantId, Guid roleId) =>
    store.DeleteAsync<TenantRole>(S(roleId), Pk(tenantId));

  public async Task RemoveRoleFromAllUsersForTenantAsync(Guid tenantId, string roleName)
  {
    var users = await VerifiedAsync(await store.QueryAsync<Fido2AppUser>(
      "ARRAY_CONTAINS(c.doc.roles, @r)", Pk(tenantId), ("@r", roleName)));
    foreach (var user in users)
    {
      user.Roles.Remove(roleName);
      await SealAndWriteAsync(user);
    }
  }

  // --- Groups --------------------------------------------------------------------------------

  public async Task<List<TenantGroup>> GetGroupsAsync()
  {
    var tenant = await RequireTenantAsync();
    return await GetGroupsForTenantAsync(tenant.Id);
  }

  public async Task<TenantGroup?> GetGroupByIdAsync(Guid groupId)
  {
    var tenant = await RequireTenantAsync();
    return await GetGroupByIdForTenantAsync(tenant.Id, groupId);
  }

  public async Task<TenantGroup?> GetGroupByNameAsync(string name)
  {
    var tenant = await RequireTenantAsync();
    return await GetGroupByNameForTenantAsync(tenant.Id, name);
  }

  public async Task UpsertGroupAsync(TenantGroup group)
  {
    var tenant = await RequireTenantAsync();
    await UpsertGroupForTenantAsync(tenant.Id, group);
  }

  public async Task DeleteGroupAsync(Guid groupId)
  {
    var tenant = await RequireTenantAsync();
    await DeleteGroupForTenantAsync(tenant.Id, groupId);
  }

  public async Task<List<TenantGroup>> GetGroupsForTenantAsync(Guid tenantId) =>
    await VerifiedAsync(await store.QueryAsync<TenantGroup>(null, Pk(tenantId)));

  public async Task<TenantGroup?> GetGroupByIdForTenantAsync(Guid tenantId, Guid groupId) =>
    await VerifiedAsync(await store.ReadAsync<TenantGroup>(S(groupId), Pk(tenantId)));

  public async Task<TenantGroup?> GetGroupByNameForTenantAsync(Guid tenantId, string name) =>
    await VerifiedAsync(await store.QueryFirstAsync<TenantGroup>("c.doc.name = @n", Pk(tenantId), ("@n", name)));

  public async Task UpsertGroupForTenantAsync(Guid tenantId, TenantGroup group)
  {
    group.TenantId = tenantId;
    await SealAndWriteAsync(group);
  }

  public async Task DeleteGroupForTenantAsync(Guid tenantId, Guid groupId)
  {
    // Unlink the group from every group that nests it, then delete the document.
    var pk = Pk(tenantId);
    var parents = await VerifiedAsync(await store.QueryAsync<TenantGroup>(
      "ARRAY_CONTAINS(c.doc.memberGroupIds, @gid)", pk, ("@gid", S(groupId))));
    foreach (var parent in parents)
    {
      parent.MemberGroupIds.Remove(groupId);
      parent.UpdatedAt = DateTime.UtcNow;
      await SealAndWriteAsync(parent);
    }
    await store.DeleteAsync<TenantGroup>(S(groupId), pk);
  }

  public async Task RemoveRoleFromAllGroupsAsync(string roleName)
  {
    var tenant = await RequireTenantAsync();
    await RemoveRoleFromAllGroupsForTenantAsync(tenant.Id, roleName);
  }

  public async Task RemoveRoleFromAllGroupsForTenantAsync(Guid tenantId, string roleName)
  {
    var groups = await VerifiedAsync(await store.QueryAsync<TenantGroup>(
      "ARRAY_CONTAINS(c.doc.roles, @r)", Pk(tenantId), ("@r", roleName)));
    foreach (var group in groups)
    {
      group.Roles.Remove(roleName);
      group.UpdatedAt = DateTime.UtcNow;
      await SealAndWriteAsync(group);
    }
  }
}
