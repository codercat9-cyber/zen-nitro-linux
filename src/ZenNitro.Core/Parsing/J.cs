using System.Text.Json;
using System.Text.Json.Nodes;

namespace ZenNitro.Core.Parsing;

// Терпимое чтение JSON, как optString/optInt у org.json: панели пишут числа
// строками и наоборот, поэтому падать на типе нельзя.
public static class J
{
    public static readonly JsonSerializerOptions Pretty = new() { WriteIndented = true };
    public static readonly JsonSerializerOptions Compact = new() { WriteIndented = false };

    public static string S(this JsonNode? o, string k, string def = "")
    {
        if (o is not JsonObject obj || obj[k] is not JsonNode v) return def;
        if (v is JsonValue jv)
        {
            if (jv.TryGetValue<string>(out var s)) return s;
            if (jv.TryGetValue<long>(out var l)) return l.ToString();
            if (jv.TryGetValue<double>(out var d)) return d.ToString(System.Globalization.CultureInfo.InvariantCulture);
            if (jv.TryGetValue<bool>(out var b)) return b ? "true" : "false";
        }
        return v.ToJsonString();
    }

    public static int I(this JsonNode? o, string k, int def = 0)
    {
        if (o is not JsonObject obj || obj[k] is not JsonValue v) return def;
        if (v.TryGetValue<int>(out var i)) return i;
        if (v.TryGetValue<long>(out var l)) return (int)l;
        if (v.TryGetValue<double>(out var d)) return (int)d;
        if (v.TryGetValue<string>(out var s) && int.TryParse(s, out var p)) return p;
        return def;
    }

    public static bool B(this JsonNode? o, string k, bool def = false)
    {
        if (o is not JsonObject obj || obj[k] is not JsonValue v) return def;
        if (v.TryGetValue<bool>(out var b)) return b;
        if (v.TryGetValue<string>(out var s)) return s is "1" or "true" or "yes";
        if (v.TryGetValue<int>(out var i)) return i != 0;
        return def;
    }

    public static JsonObject? O(this JsonNode? o, string k) => (o as JsonObject)?[k] as JsonObject;
    public static JsonArray? A(this JsonNode? o, string k) => (o as JsonObject)?[k] as JsonArray;

    public static JsonObject? ParseObj(string s)
    {
        try { return JsonNode.Parse(s, documentOptions: new JsonDocumentOptions { AllowTrailingCommas = true, CommentHandling = JsonCommentHandling.Skip }) as JsonObject; }
        catch { return null; }
    }

    public static JsonNode? Parse(string s)
    {
        try { return JsonNode.Parse(s, documentOptions: new JsonDocumentOptions { AllowTrailingCommas = true, CommentHandling = JsonCommentHandling.Skip }); }
        catch { return null; }
    }

    public static JsonArray Arr(IEnumerable<string> items)
    {
        var a = new JsonArray();
        foreach (var i in items) a.Add(i);
        return a;
    }

    public static string Join(JsonArray? a) =>
        a == null ? "" : string.Join(",", a.Select(x => x is JsonValue v && v.TryGetValue<string>(out var s) ? s : x?.ToJsonString() ?? ""));
}
