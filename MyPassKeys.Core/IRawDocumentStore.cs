namespace MyPassKeys;

/// <summary>
/// Unverified, bulk access to the six sealed document types, for the two maintenance passes that
/// must touch documents BEFORE (or regardless of) seal verification: the startup integrity
/// migration (<see cref="MyPassKeysBootstrap"/>) and the on-demand rekey
/// (<see cref="KeyRotationMaintenance"/>, <c>POST /admin/rekey</c>).
///
/// This is the documented exception to the "seal/verify plumbing lives only in the
/// <see cref="IFido2DbService"/> implementation" invariant. Do NOT use it anywhere else: it
/// neither verifies seals nor records version anchors. Callers must verify (seal + anchor)
/// before re-sealing, and record anchors only after <see cref="SaveChangesAsync"/> succeeds.
///
/// Implementations: Marten (<c>MyPassKeys.Data.Marten</c>, atomic save) and Cosmos DB
/// (<c>MyPassKeys.Data.Cosmos</c>, per-document upserts — not atomic across documents, which is
/// safe here because every pass is idempotent and can simply be re-run).
/// </summary>
public interface IRawDocumentStore
{
    /// <summary>Loads every document of <typeparamref name="T"/> across all tenants, unverified.</summary>
    Task<List<T>> LoadAllAsync<T>() where T : class;

    /// <summary>Stages a write; nothing is persisted until <see cref="SaveChangesAsync"/>.</summary>
    void Store<T>(T document) where T : class;

    /// <summary>Persists all staged writes.</summary>
    Task SaveChangesAsync();
}

/// <summary>
/// Optional one-time storage preparation run at startup before anything else touches the store
/// (e.g. creating the Cosmos DB database/containers with their unique-key policies). Marten
/// creates its schema on demand and registers no initializer.
/// </summary>
public interface IStorageInitializer
{
    Task InitializeAsync(CancellationToken cancellationToken = default);
}
