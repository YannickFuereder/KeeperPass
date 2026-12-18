using System.Runtime.InteropServices;

namespace KeeperPass.Engine.Native;

internal static unsafe partial class Win32
{
    public const uint CRYPTPROTECTMEMORY_BLOCK_SIZE = 16;
    public const uint CRYPTPROTECTMEMORY_SAME_PROCESS = 0x00;

    public const uint SEM_FAILCRITICALERRORS = 0x0001;
    public const uint SEM_NOGPFAULTERRORBOX = 0x0002;

    public const int SE_KERNEL_OBJECT = 6;
    public const uint DACL_SECURITY_INFORMATION = 0x00000004;
    public const uint PROTECTED_DACL_SECURITY_INFORMATION = 0x80000000;
    public const uint SDDL_REVISION_1 = 1;

    [LibraryImport("crypt32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool CryptProtectMemory(byte* pData, uint cbData, uint dwFlags);

    [LibraryImport("crypt32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool CryptUnprotectMemory(byte* pData, uint cbData, uint dwFlags);

    [LibraryImport("kernel32.dll")]
    public static partial uint SetErrorMode(uint uMode);

    [LibraryImport("kernel32.dll")]
    public static partial nint GetCurrentProcess();

    [LibraryImport("kernel32.dll")]
    public static partial nint LocalFree(nint hMem);

    [LibraryImport("wer.dll", StringMarshalling = StringMarshalling.Utf16)]
    public static partial int WerAddExcludedApplication(string pwzExeName, [MarshalAs(UnmanagedType.Bool)] bool bAllUsers);

    [LibraryImport("advapi32.dll", EntryPoint = "ConvertStringSecurityDescriptorToSecurityDescriptorW",
        StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool ConvertStringSecurityDescriptorToSecurityDescriptor(
        string stringSecurityDescriptor, uint stringSdRevision, out nint securityDescriptor, out uint securityDescriptorSize);

    [LibraryImport("advapi32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    public static partial bool GetSecurityDescriptorDacl(
        nint pSecurityDescriptor,
        [MarshalAs(UnmanagedType.Bool)] out bool lpbDaclPresent,
        out nint pDacl,
        [MarshalAs(UnmanagedType.Bool)] out bool lpbDaclDefaulted);

    [LibraryImport("advapi32.dll")]
    public static partial uint SetSecurityInfo(
        nint handle, int objectType, uint securityInfo, nint psidOwner, nint psidGroup, nint pDacl, nint pSacl);
}
