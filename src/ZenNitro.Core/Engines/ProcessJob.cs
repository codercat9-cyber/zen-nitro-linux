using System.Diagnostics;
using System.Runtime.InteropServices;

namespace ZenNitro.Core.Engines;

// Windows Job Object: дети (sing-box, xray, winws2, amneziawg-go) умирают
// ВМЕСТЕ с приложением, даже если оно упало или его прибили. На Android эту
// роль играл жизненный цикл сервиса; на ПК — JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE.
public sealed class ProcessJob : IDisposable
{
    private IntPtr _handle;

    // Linux: Job Object нет — ядра запоминаем и гасим при выходе программы
    // (SIGINT → SIGTERM → Kill); брошенных после аварии подбирает ReapByName.
    private readonly List<Process> _kids = new();

    public ProcessJob()
    {
        if (!OperatingSystem.IsWindows())
        {
            AppDomain.CurrentDomain.ProcessExit += (_, _) => KillKids();
            return;
        }
        _handle = CreateJobObject(IntPtr.Zero, null);
        if (_handle == IntPtr.Zero) return;
        var info = new JOBOBJECT_BASIC_LIMIT_INFORMATION { LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE };
        var ext = new JOBOBJECT_EXTENDED_LIMIT_INFORMATION { BasicLimitInformation = info };
        var len = Marshal.SizeOf(ext);
        var ptr = Marshal.AllocHGlobal(len);
        try
        {
            Marshal.StructureToPtr(ext, ptr, false);
            SetInformationJobObject(_handle, JobObjectExtendedLimitInformation, ptr, (uint)len);
        }
        finally { Marshal.FreeHGlobal(ptr); }
    }

    public void Add(Process p)
    {
        if (!OperatingSystem.IsWindows())
        {
            lock (_kids) { _kids.RemoveAll(k => { try { return k.HasExited; } catch { return true; } }); _kids.Add(p); }
            return;
        }
        if (_handle != IntPtr.Zero)
            try { AssignProcessToJobObject(_handle, p.Handle); } catch { }
    }

    private void KillKids()
    {
        List<Process> kids;
        lock (_kids) kids = _kids.ToList();
        foreach (var k in kids)
            try { if (!k.HasExited && !ProcEngine.Graceful(k, 2000)) k.Kill(true); } catch { }
    }

    public void Dispose()
    {
        if (!OperatingSystem.IsWindows()) { KillKids(); return; }
        if (_handle != IntPtr.Zero) { CloseHandle(_handle); _handle = IntPtr.Zero; }
    }

    private const uint JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x2000;
    private const int JobObjectExtendedLimitInformation = 9;

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)] private static extern IntPtr CreateJobObject(IntPtr a, string? name);
    [DllImport("kernel32.dll")] private static extern bool SetInformationJobObject(IntPtr job, int infoClass, IntPtr info, uint len);
    [DllImport("kernel32.dll")] private static extern bool AssignProcessToJobObject(IntPtr job, IntPtr process);
    [DllImport("kernel32.dll")] private static extern bool CloseHandle(IntPtr h);

    [StructLayout(LayoutKind.Sequential)]
    private struct JOBOBJECT_BASIC_LIMIT_INFORMATION
    {
        public long PerProcessUserTimeLimit, PerJobUserTimeLimit;
        public uint LimitFlags;
        public UIntPtr MinimumWorkingSetSize, MaximumWorkingSetSize;
        public uint ActiveProcessLimit;
        public UIntPtr Affinity;
        public uint PriorityClass, SchedulingClass;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct IO_COUNTERS { public ulong R, W, O, Rb, Wb, Ob; }

    [StructLayout(LayoutKind.Sequential)]
    private struct JOBOBJECT_EXTENDED_LIMIT_INFORMATION
    {
        public JOBOBJECT_BASIC_LIMIT_INFORMATION BasicLimitInformation;
        public IO_COUNTERS IoInfo;
        public UIntPtr ProcessMemoryLimit, JobMemoryLimit, PeakProcessMemoryUsed, PeakJobMemoryUsed;
    }

    // Общий Job на всё приложение — заводится один раз.
    public static ProcessJob Shared { get; } = new();
}
