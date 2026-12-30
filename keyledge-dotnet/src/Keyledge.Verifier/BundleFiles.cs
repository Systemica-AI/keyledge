namespace Keyledge.Verifier;

/// <summary>
/// Read-only confined file accessor for bundle directories or in-memory maps.
/// Refuses absolute paths, backslashes, drive letters, and <c>..</c> traversal segments.
/// </summary>
public abstract class BundleFiles
{
    /// <summary>Open a bundle directory on disk.</summary>
    public static BundleFiles FromDirectory(string directory) => new DirectoryFiles(Path.GetFullPath(directory));

    /// <summary>Open an in-memory map of relative bundle paths to raw bytes.</summary>
    public static BundleFiles FromMemory(IReadOnlyDictionary<string, byte[]> files) => new MemoryFiles(files);

    /// <summary>True when <paramref name="path"/> is a safe relative path confined inside the bundle.</summary>
    public static bool IsSafePath(string path) =>
        path.Length > 0
        && !path.Contains('\\')
        && !path.Contains(':')
        && !path.StartsWith('/')
        && path.Split('/').All(seg => seg.Length > 0 && seg != "." && seg != "..");

    /// <summary>Read raw bytes for <paramref name="path"/>, or null if absent or unsafe.</summary>
    public abstract byte[]? Read(string path);

    private sealed class DirectoryFiles(string root) : BundleFiles
    {
        public override byte[]? Read(string path)
        {
            if (!IsSafePath(path)) return null;
            string full = Path.GetFullPath(Path.Combine(root, path));
            return File.Exists(full) ? File.ReadAllBytes(full) : null;
        }
    }

    private sealed class MemoryFiles(IReadOnlyDictionary<string, byte[]> files) : BundleFiles
    {
        public override byte[]? Read(string path) => IsSafePath(path) && files.TryGetValue(path, out var b) ? b : null;
    }
}
