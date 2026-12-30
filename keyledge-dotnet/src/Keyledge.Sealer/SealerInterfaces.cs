using System.Collections.Concurrent;
using System.Security.Cryptography;
using Keyledge.Wire;

namespace Keyledge.Sealer;

/// <summary>Asynchronous out-of-band commitment sink (never invoked synchronously on agent hot paths).</summary>
public interface ICommitmentSink
{
    /// <summary>Transmit a batch of canonical zero-PII envelope UTF-8 payloads.</summary>
    ValueTask WriteBatchAsync(IReadOnlyList<byte[]> canonicalEnvelopes, CancellationToken cancellationToken = default);
}

/// <summary>In-memory sink capturing flushed canonical envelopes for offline tests and dry-run inspection.</summary>
public sealed class InMemoryCommitmentSink : ICommitmentSink
{
    private readonly ConcurrentQueue<byte[]> _received = new();
    /// <summary>Snapshot of all flushed canonical envelopes.</summary>
    public IReadOnlyList<byte[]> FlushedEnvelopes => _received.ToArray();
    /// <inheritdoc />
    public ValueTask WriteBatchAsync(IReadOnlyList<byte[]> canonicalEnvelopes, CancellationToken cancellationToken = default)
    {
        foreach (var e in canonicalEnvelopes) _received.Enqueue(e);
        return ValueTask.CompletedTask;
    }
}

/// <summary>Ephemeral 256-bit data encryption key material minted by customer KMS.</summary>
/// <param name="DekKeyId">Customer KMS key identifier (e.g. <c>kms://customer-kv/...</c>).</param>
/// <param name="PlaintextDek">Raw 32-byte AES-256 key; immediately zeroized by the sealer after encryption.</param>
/// <param name="WrappedDek">KMS-wrapped key ciphertext stored alongside encrypted WORM payload.</param>
public sealed record EphemeralDek(string DekKeyId, byte[] PlaintextDek, byte[] WrappedDek);

/// <summary>Customer-boundary KMS provider generating ephemeral per-subject AES-256 DEKs.</summary>
public interface IKmsDekProvider
{
    /// <summary>Generate a fresh ephemeral 256-bit DEK for <paramref name="scopeKey"/>.</summary>
    EphemeralDek GenerateDataKey(string scopeKey);
}

/// <summary>Offline customer-boundary KMS provider for unit tests and local WORM sealing.</summary>
public sealed class EphemeralLocalKmsDekProvider(string keyPrefix = "kms://customer-kv/keyledge-dek") : IKmsDekProvider
{
    private long _counter;
    /// <inheritdoc />
    public EphemeralDek GenerateDataKey(string scopeKey)
    {
        long id = Interlocked.Increment(ref _counter);
        byte[] dek = RandomNumberGenerator.GetBytes(32);
        byte[] wrapped = SHA256.HashData(dek);
        return new($"{keyPrefix}-{scopeKey}-{id}", dek, wrapped);
    }
}

/// <summary>Customer-controlled WORM blob writer (Azure Immutable Blob, GCS Bucket Lock, or S3 Object Lock).</summary>
public interface IWormBlobWriter
{
    /// <summary>Storage scheme identifier (must be an allowed v1.0 customer WORM scheme).</summary>
    string StorageScheme { get; }
    /// <summary>Persist encrypted ciphertext and wrapped DEK immutably; return customer object URI.</summary>
    string PutImmutableObject(string objectKey, ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> tag, ReadOnlySpan<byte> wrappedDek, string dekKeyId);
}

/// <summary>In-memory customer WORM writer storing encrypted blobs locally for offline tests.</summary>
public sealed class InMemoryWormBlobWriter : IWormBlobWriter
{
    private readonly ConcurrentDictionary<string, (byte[] Ciphertext, byte[] Nonce, byte[] Tag, byte[] WrappedDek, string DekKeyId)> _blobs = new(StringComparer.Ordinal);
    /// <summary>Create in-memory WORM writer after enforcing strict v1.0 custody lock on <paramref name="storageScheme"/>.</summary>
    public InMemoryWormBlobWriter(string storageScheme = "azure-blob-immutable", string bucketPrefix = "worm://customer-vault")
    {
        WireValidators.ValidateWormScheme(storageScheme);
        StorageScheme = storageScheme;
        BucketPrefix = bucketPrefix;
    }
    /// <inheritdoc />
    public string StorageScheme { get; }
    /// <summary>Logical URI prefix inside customer cloud.</summary>
    public string BucketPrefix { get; }
    /// <summary>Count of encrypted immutable blobs written.</summary>
    public int Count => _blobs.Count;
    /// <inheritdoc />
    public string PutImmutableObject(string objectKey, ReadOnlySpan<byte> ciphertext, ReadOnlySpan<byte> nonce, ReadOnlySpan<byte> tag, ReadOnlySpan<byte> wrappedDek, string dekKeyId)
    {
        WireValidators.ValidateWormScheme(StorageScheme);
        string uri = $"{BucketPrefix}/{objectKey}";
        _blobs[uri] = (ciphertext.ToArray(), nonce.ToArray(), tag.ToArray(), wrappedDek.ToArray(), dekKeyId);
        return uri;
    }
}

/// <summary>Content-blind handle referencing a sealed belief without exposing plaintext.</summary>
public sealed record BeliefHandle(string TenantId, string ScopeTier, string NsId, string BeliefId, string SubjectCommit, string AttributeTag, string ValueCommit, string FieldMerkleRoot, long Seq, string EnvelopeHash);

/// <summary>Configuration for <see cref="KeyledgeSealer"/>.</summary>
public sealed class KeyledgeSealerOptions
{
    /// <summary>Tenant identifier.</summary>
    public required string TenantId { get; init; }
    /// <summary>Organizational scope tier (<c>seat</c>, <c>project</c>, <c>division</c>, or <c>org</c>).</summary>
    public required string ScopeTier { get; init; }
    /// <summary>Mandatory M-1 UUID-canonical namespace identifier.</summary>
    public required string NsId { get; init; }
    /// <summary>Logical agent or workflow stream identifier.</summary>
    public required string StreamId { get; init; }
    /// <summary>Customer-held 256-bit HMAC blinding key (never leaves customer boundary).</summary>
    public required byte[] BlindingKey { get; init; }
    /// <summary>Maximum in-memory queue bytes for async ring buffer (default 8 MiB).</summary>
    public int MaxQueueBytes { get; init; } = 8 * 1024 * 1024;
    /// <summary>Maximum envelopes flushed per async batch.</summary>
    public int BatchSize { get; init; } = 64;
    /// <summary>Background flush cadence.</summary>
    public TimeSpan FlushInterval { get; init; } = TimeSpan.FromMilliseconds(50);
    /// <summary>When true, envelopes are built locally without transmitting to the sink.</summary>
    public bool DryRun { get; init; }
    /// <summary>Optional customer WORM dual-writer.</summary>
    public IWormBlobWriter? WormWriter { get; init; }
    /// <summary>Optional customer KMS ephemeral DEK provider.</summary>
    public IKmsDekProvider? KmsProvider { get; init; }
    /// <summary>Optional async out-of-band sink.</summary>
    public ICommitmentSink? Sink { get; init; }
    /// <summary>Optional deterministic clock for reproducible sealing.</summary>
    public TimeProvider TimeProvider { get; init; } = TimeProvider.System;
}
