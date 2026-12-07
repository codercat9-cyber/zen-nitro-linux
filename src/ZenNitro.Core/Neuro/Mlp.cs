using System.Text.Json.Serialization;

namespace ZenNitro.Core.Neuro;

// Маленький многослойный перцептрон: вход → скрытый (tanh) → выход.
// Без внешних библиотек: на линии крутится раз в секунду, считать там нечего,
// а тянуть ради этого ONNX/ML.NET — сотни мегабайт.
public sealed class Mlp
{
    public int In { get; set; }
    public int Hid { get; set; }
    public int Out { get; set; }
    public double[] W1 { get; set; } = Array.Empty<double>();   // Hid × In
    public double[] B1 { get; set; } = Array.Empty<double>();
    public double[] W2 { get; set; } = Array.Empty<double>();   // Out × Hid
    public double[] B2 { get; set; } = Array.Empty<double>();
    public long Steps { get; set; }

    public Mlp() { }

    public Mlp(int input, int hidden, int output, int seed)
    {
        In = input; Hid = hidden; Out = output;
        var r = new Random(seed);
        double Init(int fanIn) => (r.NextDouble() * 2 - 1) * Math.Sqrt(1.0 / fanIn);   // Ксавье для tanh
        W1 = Enumerable.Range(0, Hid * In).Select(_ => Init(In)).ToArray();
        B1 = new double[Hid];
        W2 = Enumerable.Range(0, Out * Hid).Select(_ => Init(Hid) * 0.5).ToArray();
        B2 = new double[Out];
    }

    [JsonIgnore] public bool Valid => In > 0 && W1.Length == Hid * In && W2.Length == Out * Hid;

    public double[] Forward(double[] x, out double[] h)
    {
        h = new double[Hid];
        for (var j = 0; j < Hid; j++)
        {
            var s = B1[j];
            var row = j * In;
            for (var i = 0; i < In; i++) s += W1[row + i] * x[i];
            h[j] = Math.Tanh(s);
        }
        var y = new double[Out];
        for (var k = 0; k < Out; k++)
        {
            var s = B2[k];
            var row = k * Hid;
            for (var j = 0; j < Hid; j++) s += W2[row + j] * h[j];
            y[k] = s;
        }
        return y;
    }

    public double[] Forward(double[] x) => Forward(x, out _);

    // Шаг SGD по одному выходу: градиент квадратичной ошибки (y_k − target),
    // либо — для логистического выхода — сразу (σ(y_k) − target).
    public double Train(double[] x, int k, double target, double lr, bool logistic = false)
    {
        var y = Forward(x, out var h);
        var pred = logistic ? Sigmoid(y[k]) : y[k];
        var err = pred - target;
        var g = Math.Clamp(err, -2, 2);
        var row = k * Hid;
        var dh = new double[Hid];
        for (var j = 0; j < Hid; j++)
        {
            dh[j] = g * W2[row + j] * (1 - h[j] * h[j]);
            W2[row + j] -= lr * g * h[j];
        }
        B2[k] -= lr * g;
        for (var j = 0; j < Hid; j++)
        {
            var r1 = j * In;
            for (var i = 0; i < In; i++) W1[r1 + i] -= lr * dh[j] * x[i];
            B1[j] -= lr * dh[j];
        }
        Steps++;
        return err * err;
    }

    public static double Sigmoid(double v) => 1.0 / (1.0 + Math.Exp(-v));
}
