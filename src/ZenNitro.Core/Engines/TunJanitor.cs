using System.Runtime.InteropServices;
using System.Text;

namespace ZenNitro.Core.Engines;

// Уборщик «призраков» wintun: адаптеры наших имён (ZenTun*, ZenNitro*),
// которых в системе уже нет физически (ядро убили до того, как оно их сняло),
// но имя подключения ими всё ещё занято. Такой призрак и роняет подъём:
// «create adapter: already exists | open existing adapter: Element not found».
// Трогаем ТОЛЬКО отсутствующие устройства класса Net с нашими именами.
public static class TunJanitor
{
    private static Guid NetClass = new("4d36e972-e325-11ce-bfc1-08002be10318");
    private const uint SPDRP_DEVICEDESC = 0x00, SPDRP_FRIENDLYNAME = 0x0C;
    private const uint DIF_REMOVE = 0x05;
    private const int CR_NO_SUCH_DEVINST = 0x0D;

    private static readonly string[] Prefixes = { "ZenTun", "ZenNitro" };

    public static List<string> RemoveGhosts()
    {
        var removed = new List<string>();
        if (!OperatingSystem.IsWindows())
        {
            // Linux: TUN ядра исчезает вместе с процессом, но после kill -9 могут
            // остаться интерфейсы zentunN / zenawgN (persist) — их и снимаем. Зовётся
            // перед подъёмом, когда своих ядер уже нет.
            try
            {
                foreach (var n in System.Net.NetworkInformation.NetworkInterface.GetAllNetworkInterfaces())
                    if (System.Text.RegularExpressions.Regex.IsMatch(n.Name, "^zen(tun|awg)[0-9]$") && LinuxRoot.Run("link-del", n.Name).ok)
                        removed.Add(n.Name);
            }
            catch { }
            return removed;
        }
        var set = SetupDiGetClassDevsW(ref NetClass, null, IntPtr.Zero, 0);   // без DIGCF_PRESENT — с отсутствующими
        if (set == IntPtr.Zero || set == new IntPtr(-1)) return removed;
        try
        {
            for (uint i = 0; ; i++)
            {
                var d = new SP_DEVINFO_DATA { cbSize = (uint)Marshal.SizeOf<SP_DEVINFO_DATA>() };
                if (!SetupDiEnumDeviceInfo(set, i, ref d)) break;
                var name = Prop(set, ref d, SPDRP_FRIENDLYNAME);
                if (name.Length == 0) name = Prop(set, ref d, SPDRP_DEVICEDESC);
                if (!Prefixes.Any(p => name.StartsWith(p, StringComparison.OrdinalIgnoreCase))) continue;
                if (CM_Get_DevNode_Status(out _, out _, d.DevInst, 0) != CR_NO_SUCH_DEVINST) continue;   // живой — не трогаем
                if (SetupDiCallClassInstaller(DIF_REMOVE, set, ref d)) removed.Add(name);
            }
        }
        finally { SetupDiDestroyDeviceInfoList(set); }
        return removed;
    }

    private static string Prop(IntPtr set, ref SP_DEVINFO_DATA d, uint prop)
    {
        var buf = new byte[1024];
        if (!SetupDiGetDeviceRegistryPropertyW(set, ref d, prop, out _, buf, (uint)buf.Length, out var req)) return "";
        return Encoding.Unicode.GetString(buf, 0, (int)Math.Min(req, (uint)buf.Length)).TrimEnd('\0');
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SP_DEVINFO_DATA { public uint cbSize; public Guid ClassGuid; public uint DevInst; public IntPtr Reserved; }

    [DllImport("setupapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr SetupDiGetClassDevsW(ref Guid classGuid, string? enumerator, IntPtr hwnd, uint flags);
    [DllImport("setupapi.dll", SetLastError = true)]
    private static extern bool SetupDiEnumDeviceInfo(IntPtr set, uint index, ref SP_DEVINFO_DATA data);
    [DllImport("setupapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool SetupDiGetDeviceRegistryPropertyW(IntPtr set, ref SP_DEVINFO_DATA data, uint prop, out uint regType, byte[] buf, uint size, out uint required);
    [DllImport("setupapi.dll", SetLastError = true)]
    private static extern bool SetupDiCallClassInstaller(uint fn, IntPtr set, ref SP_DEVINFO_DATA data);
    [DllImport("setupapi.dll", SetLastError = true)]
    private static extern bool SetupDiDestroyDeviceInfoList(IntPtr set);
    [DllImport("cfgmgr32.dll")]
    private static extern int CM_Get_DevNode_Status(out uint status, out uint problem, uint devInst, uint flags);
}
