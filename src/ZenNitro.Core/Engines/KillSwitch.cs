using System.Runtime.InteropServices;

namespace ZenNitro.Core.Engines;

// Kill switch — Windows Filtering Platform в ДИНАМИЧЕСКОЙ сессии: фильтры
// живут, пока открыт хэндл движка, и исчезают сами, если приложение упало.
// Брандмауэр Windows не трогаем, следов в системе не остаётся.
//
// Пока туннель лежит: наружу пускаем только свои ядра (переподъём), петлю,
// локальную сеть и DHCP; всё остальное — блок на ALE_AUTH_CONNECT v4/v6.
public sealed class KillSwitch : IDisposable
{
    private IntPtr _engine;
    public bool Engaged { get; private set; }

    private static readonly Guid SubLayer = new("6b3c2e1f-7a4d-4c8e-9f10-5a2b3c4d5e6f");
    private static readonly Guid LayerConnectV4 = new("c38d57d1-05a7-4c33-904f-7fbceee60e82");
    private static readonly Guid LayerConnectV6 = new("4a72393b-319f-44bc-84c3-ba54dcb3b6b4");
    private static readonly Guid CondFlags = new("632ce23b-5167-435c-86d7-e903684aa80c");
    private static readonly Guid CondAppId = new("d78e1e87-8644-4ea5-9437-d809ecefc971");
    private static readonly Guid CondRemoteAddr = new("b235ae9a-1d64-49b8-a44c-5ff3d9095045");
    private static readonly Guid CondRemotePort = new("c35a604d-d22b-4e1a-91b4-68f674ee674b");

    private const uint FWP_ACTION_BLOCK = 0x1001, FWP_ACTION_PERMIT = 0x1002;
    private const uint FWP_UINT8 = 1, FWP_UINT16 = 2, FWP_UINT32 = 3, FWP_BYTE_BLOB_TYPE = 12, FWP_V4_ADDR_MASK = 0x100;
    // FWP_MATCH_TYPE из fwptypes.h: EQUAL = 0, FLAGS_ALL_SET = 6. Здесь стояло 10
    // (это NOT_EQUAL) — фильтр петли падал с FWP_E_MATCH_TYPE_MISMATCH 0x80320026
    // (журнал 20.11.2026, восемь раз), и kill switch не включался вовсе.
    private const uint FWP_MATCH_EQUAL = 0, FWP_MATCH_FLAGS_ALL_SET = 6;
    private const uint FWP_E_ALREADY_EXISTS = 0x80320009;
    private const uint FWP_CONDITION_FLAG_IS_LOOPBACK = 0x1;
    private const uint FWPM_SESSION_FLAG_DYNAMIC = 0x1;

    public string LastError { get; private set; } = "";

    public bool Engage(IEnumerable<string> allowExes)
    {
        if (Engaged) return true;
        if (!OperatingSystem.IsWindows())
        {
            // Linux: таблица nftables через корневой помощник. Ядра Zen пускаются
            // по метке (sing-box route.default_mark, fwmark AWG), сам клиент — по
            // своей cgroup (ярлык запускает его в scope «zen-nitro»).
            var (ok, output) = LinuxRoot.Run("ks-on", Environment.ProcessId.ToString());
            Engaged = ok;
            LastError = ok ? "" : output;
            return ok;
        }
        var session = new FWPM_SESSION0 { flags = FWPM_SESSION_FLAG_DYNAMIC };
        var name = Marshal.StringToHGlobalUni("ZEN NITRO kill switch");
        session.displayData.name = name;
        var rc = FwpmEngineOpen0(null, 10, IntPtr.Zero, ref session, out _engine);
        Marshal.FreeHGlobal(name);
        if (rc != 0) { LastError = $"FwpmEngineOpen0: 0x{rc:x}"; return false; }

        var allocs = new List<IntPtr>();
        var appIds = new List<IntPtr>();
        try
        {
            if ((rc = FwpmTransactionBegin0(_engine, 0)) != 0) throw new InvalidOperationException($"TransactionBegin 0x{rc:x}");
            var sl = new FWPM_SUBLAYER0 { subLayerKey = SubLayer, weight = 0xFFFF };
            sl.displayData.name = Keep(allocs, Marshal.StringToHGlobalUni("ZEN NITRO"));
            // Подслой мог остаться от прошлого включения в этой же сессии — это не ошибка.
            if ((rc = FwpmSubLayerAdd0(_engine, ref sl, IntPtr.Zero)) != 0 && rc != FWP_E_ALREADY_EXISTS) throw new InvalidOperationException($"SubLayerAdd 0x{rc:x}");

            foreach (var layer in new[] { LayerConnectV4, LayerConnectV6 })
            {
                // Петля.
                Add(layer, FWP_ACTION_PERMIT, 15, allocs, Cond(CondFlags, FWP_MATCH_FLAGS_ALL_SET, FWP_UINT32, (IntPtr)FWP_CONDITION_FLAG_IS_LOOPBACK));
                // Свои ядра и само приложение.
                foreach (var exe in allowExes.Where(File.Exists))
                {
                    if (FwpmGetAppIdFromFileName0(exe, out var blob) != 0) continue;
                    appIds.Add(blob);
                    Add(layer, FWP_ACTION_PERMIT, 14, allocs, Cond(CondAppId, FWP_MATCH_EQUAL, FWP_BYTE_BLOB_TYPE, blob));
                }
            }
            // Локальная сеть и DHCP (v4).
            foreach (var (addr, mask) in new[] { (0x0A000000u, 0xFF000000u), (0xAC100000u, 0xFFF00000u), (0xC0A80000u, 0xFFFF0000u), (0xA9FE0000u, 0xFFFF0000u) })
            {
                var m = Keep(allocs, Marshal.AllocHGlobal(8));
                Marshal.WriteInt32(m, 0, unchecked((int)addr));
                Marshal.WriteInt32(m, 4, unchecked((int)mask));
                Add(LayerConnectV4, FWP_ACTION_PERMIT, 13, allocs, Cond(CondRemoteAddr, FWP_MATCH_EQUAL, FWP_V4_ADDR_MASK, m));
            }
            Add(LayerConnectV4, FWP_ACTION_PERMIT, 13, allocs, Cond(CondRemotePort, FWP_MATCH_EQUAL, FWP_UINT16, (IntPtr)67));
            // Всё остальное — блок.
            Add(LayerConnectV4, FWP_ACTION_BLOCK, 0, allocs);
            Add(LayerConnectV6, FWP_ACTION_BLOCK, 0, allocs);

            if ((rc = FwpmTransactionCommit0(_engine)) != 0) throw new InvalidOperationException($"Commit 0x{rc:x}");
            Engaged = true;
            return true;
        }
        catch (Exception e)
        {
            LastError = e.Message;
            FwpmTransactionAbort0(_engine);
            FwpmEngineClose0(_engine);
            _engine = IntPtr.Zero;
            return false;
        }
        finally
        {
            foreach (var p in allocs) Marshal.FreeHGlobal(p);
            foreach (var b in appIds) { var x = b; FwpmFreeMemory0(ref x); }
        }
    }

    public void Release()
    {
        if (!OperatingSystem.IsWindows())
        {
            if (Engaged) LinuxRoot.Run("ks-off");
            Engaged = false;
            return;
        }
        if (_engine != IntPtr.Zero) { FwpmEngineClose0(_engine); _engine = IntPtr.Zero; }
        Engaged = false;
    }

    public void Dispose() => Release();

    private static IntPtr Keep(List<IntPtr> l, IntPtr p) { l.Add(p); return p; }

    private static FWPM_FILTER_CONDITION0 Cond(Guid field, uint match, uint type, IntPtr value) =>
        new() { fieldKey = field, matchType = match, conditionValue = new FWP_CONDITION_VALUE0 { type = type, value = value } };

    private void Add(Guid layer, uint action, byte weight, List<IntPtr> allocs, params FWPM_FILTER_CONDITION0[] conds)
    {
        var f = new FWPM_FILTER0
        {
            filterKey = Guid.NewGuid(),
            layerKey = layer,
            subLayerKey = SubLayer,
            weight = new FWP_VALUE0 { type = FWP_UINT8, value = (IntPtr)weight },
            numFilterConditions = (uint)conds.Length,
            action = new FWPM_ACTION0 { type = action }
        };
        f.displayData.name = Keep(allocs, Marshal.StringToHGlobalUni("ZEN NITRO kill switch"));
        if (conds.Length > 0)
        {
            var size = Marshal.SizeOf<FWPM_FILTER_CONDITION0>();
            var arr = Keep(allocs, Marshal.AllocHGlobal(size * conds.Length));
            for (var i = 0; i < conds.Length; i++) Marshal.StructureToPtr(conds[i], arr + i * size, false);
            f.filterCondition = arr;
        }
        var rc = FwpmFilterAdd0(_engine, ref f, IntPtr.Zero, out _);
        if (rc != 0) throw new InvalidOperationException($"FilterAdd 0x{rc:x}");
    }

    // ---------------------------------------------------------------- interop
    [StructLayout(LayoutKind.Sequential)] private struct FWPM_DISPLAY_DATA0 { public IntPtr name, description; }
    [StructLayout(LayoutKind.Sequential)] private struct FWP_BYTE_BLOB { public uint size; public IntPtr data; }
    [StructLayout(LayoutKind.Sequential)] private struct FWP_VALUE0 { public uint type; public IntPtr value; }
    [StructLayout(LayoutKind.Sequential)] private struct FWP_CONDITION_VALUE0 { public uint type; public IntPtr value; }
    [StructLayout(LayoutKind.Sequential)] private struct FWPM_FILTER_CONDITION0 { public Guid fieldKey; public uint matchType; public FWP_CONDITION_VALUE0 conditionValue; }
    [StructLayout(LayoutKind.Sequential)] private struct FWPM_ACTION0 { public uint type; public Guid filterType; }
    [StructLayout(LayoutKind.Explicit, Size = 16)] private struct CONTEXT_UNION { [FieldOffset(0)] public ulong rawContext; }

    [StructLayout(LayoutKind.Sequential)]
    private struct FWPM_FILTER0
    {
        public Guid filterKey;
        public FWPM_DISPLAY_DATA0 displayData;
        public uint flags;
        public IntPtr providerKey;
        public FWP_BYTE_BLOB providerData;
        public Guid layerKey;
        public Guid subLayerKey;
        public FWP_VALUE0 weight;
        public uint numFilterConditions;
        public IntPtr filterCondition;
        public FWPM_ACTION0 action;
        public CONTEXT_UNION context;
        public IntPtr reserved;
        public ulong filterId;
        public FWP_VALUE0 effectiveWeight;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FWPM_SUBLAYER0
    {
        public Guid subLayerKey;
        public FWPM_DISPLAY_DATA0 displayData;
        public uint flags;
        public IntPtr providerKey;
        public FWP_BYTE_BLOB providerData;
        public ushort weight;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FWPM_SESSION0
    {
        public Guid sessionKey;
        public FWPM_DISPLAY_DATA0 displayData;
        public uint flags;
        public uint txnWaitTimeoutInMSec;
        public uint processId;
        public IntPtr sid;
        public IntPtr username;
        public int kernelMode;
    }

    [DllImport("fwpuclnt.dll", CharSet = CharSet.Unicode)] private static extern uint FwpmEngineOpen0(string? server, uint authn, IntPtr authId, ref FWPM_SESSION0 session, out IntPtr engine);
    [DllImport("fwpuclnt.dll")] private static extern uint FwpmEngineClose0(IntPtr engine);
    [DllImport("fwpuclnt.dll")] private static extern uint FwpmTransactionBegin0(IntPtr engine, uint flags);
    [DllImport("fwpuclnt.dll")] private static extern uint FwpmTransactionCommit0(IntPtr engine);
    [DllImport("fwpuclnt.dll")] private static extern uint FwpmTransactionAbort0(IntPtr engine);
    [DllImport("fwpuclnt.dll")] private static extern uint FwpmSubLayerAdd0(IntPtr engine, ref FWPM_SUBLAYER0 sl, IntPtr sd);
    [DllImport("fwpuclnt.dll")] private static extern uint FwpmFilterAdd0(IntPtr engine, ref FWPM_FILTER0 f, IntPtr sd, out ulong id);
    [DllImport("fwpuclnt.dll", CharSet = CharSet.Unicode)] private static extern uint FwpmGetAppIdFromFileName0(string file, out IntPtr appId);
    [DllImport("fwpuclnt.dll")] private static extern void FwpmFreeMemory0(ref IntPtr p);
}
