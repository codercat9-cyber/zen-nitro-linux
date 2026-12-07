using System.Text.Json;
using ZenNitro.Core.Model;

namespace ZenNitro.Core;

// Кеш нод и AWG-профилей на диске: без него любая сетевая осечка обнуляла
// бы список серверов (как nodeCache в Android Prefs).
public static class Store
{
    private static readonly JsonSerializerOptions Opt = new() { WriteIndented = true, PropertyNamingPolicy = JsonNamingPolicy.CamelCase };
    private static readonly object Lock = new();

    public static List<Node> LoadNodes() => Load<List<Node>>(Paths.NodesFile) ?? new();
    public static void SaveNodes(IEnumerable<Node> nodes) => Save(Paths.NodesFile, nodes.ToList());

    public static List<AwgProfile> LoadAwg() => Load<List<AwgProfile>>(Paths.AwgFile) ?? new();
    public static void SaveAwg(IEnumerable<AwgProfile> list) => Save(Paths.AwgFile, list.ToList());

    private static T? Load<T>(string f)
    {
        try { return File.Exists(f) ? JsonSerializer.Deserialize<T>(File.ReadAllText(f), Opt) : default; }
        catch (Exception e) { Journal.Warn($"Файл {System.IO.Path.GetFileName(f)} не прочитался: {e.Message}"); return default; }
    }

    private static void Save<T>(string f, T v)
    {
        lock (Lock)
        {
            Directory.CreateDirectory(Paths.Data);
            var tmp = f + ".tmp";
            File.WriteAllText(tmp, JsonSerializer.Serialize(v, Opt));
            File.Move(tmp, f, true);
        }
    }

    // Постоянный идентификатор устройства для HWID панелей (свой хеш на каждую
    // панель — разные провайдеры не сопоставят одно устройство).
    public static string DeviceId()
    {
        try
        {
            if (File.Exists(Paths.DeviceFile)) return File.ReadAllText(Paths.DeviceFile).Trim();
            var id = Convert.ToHexString(System.Security.Cryptography.RandomNumberGenerator.GetBytes(16)).ToLowerInvariant();
            Directory.CreateDirectory(Paths.Data);
            File.WriteAllText(Paths.DeviceFile, id);
            return id;
        }
        catch { return "zen-nitro-windows"; }
    }
}
