using System.ComponentModel;
using System.Security.Principal;
using KeeperPass.Engine.Native;

namespace KeeperPass.Engine.Security;

internal static class ProcessHardening
{
    // PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE
    private const string UserRights = "0x101001";

    public static void Apply()
    {
        Win32.SetErrorMode(Win32.SEM_FAILCRITICALERRORS | Win32.SEM_NOGPFAULTERRORBOX);
        ExcludeFromErrorReporting();
        RestrictProcessDacl();
    }

    private static void ExcludeFromErrorReporting()
    {
        var exe = Environment.ProcessPath;
        if (exe is null) return;
        var hr = Win32.WerAddExcludedApplication(exe, false);
        if (hr != 0) Log.Warn($"WerAddExcludedApplication failed: 0x{hr:X8}");
    }

    /// <summary>
    /// Replaces the process DACL so only SYSTEM and Administrators get full access.
    /// The user (and the implicit owner rights, via OW) may only terminate, query and wait,
    /// so other processes running as the same user cannot read or write our memory.
    /// Handles opened before this call, such as the parent's, keep their access.
    /// </summary>
    private static void RestrictProcessDacl()
    {
        var userSid = WindowsIdentity.GetCurrent().User?.Value
                      ?? throw new InvalidOperationException("Cannot resolve current user SID.");
        var sddl = $"D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;{UserRights};;;{userSid})(A;;{UserRights};;;OW)";

        if (!Win32.ConvertStringSecurityDescriptorToSecurityDescriptor(sddl, Win32.SDDL_REVISION_1, out var sd, out _))
            throw new Win32Exception();
        try
        {
            if (!Win32.GetSecurityDescriptorDacl(sd, out var present, out var dacl, out _) || !present)
                throw new Win32Exception();

            var rc = Win32.SetSecurityInfo(
                Win32.GetCurrentProcess(), Win32.SE_KERNEL_OBJECT,
                Win32.DACL_SECURITY_INFORMATION | Win32.PROTECTED_DACL_SECURITY_INFORMATION,
                0, 0, dacl, 0);
            if (rc != 0) throw new Win32Exception((int)rc);
        }
        finally
        {
            Win32.LocalFree(sd);
        }
    }
}
