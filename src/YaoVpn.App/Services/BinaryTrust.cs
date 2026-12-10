using System.Security.Cryptography;

namespace YaoVpn.App.Services;

public static class BinaryTrust
{
    public const string Version = "1.14.8";
    // Replaced only after validating the pinned official release archive.
    public const string ExpectedSha256 = "3d017d140f8036abbadb1d66da82511a79db26312e46b2df03f19ec89f5cec1f";
    public static string CorePath => Path.Combine(AppContext.BaseDirectory, "core", "sing-box.exe");
    public static FileStream OpenVerifiedCore()
    {
        // Keep a non-write/non-delete shared handle alive until the child exits (prevents replacement after hash verification).
        var handle = new FileStream(CorePath, FileMode.Open, FileAccess.Read, FileShare.Read);
        try
        {
            if (!Convert.ToHexString(SHA256.HashData(handle)).Equals(ExpectedSha256, StringComparison.OrdinalIgnoreCase))
                throw new IOException("VPN 엔진 무결성 검사에 실패했습니다. 공식 빌드를 다시 준비해 주세요.");
            handle.Position = 0;
            return handle;
        }
        catch { handle.Dispose(); throw; }
    }
}
