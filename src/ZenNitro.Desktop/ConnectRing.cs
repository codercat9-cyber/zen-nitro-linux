using System.Globalization;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Input;
using Avalonia.Media;
using Avalonia.Threading;

namespace ZenNitro.Desktop;

// Кольцо «Подключиться» по слепку (раздел 5.1) — как в Windows и Android:
// 250×250, окружность 3 px радиусом (сторона/2 − 12), мягкое свечение с пульсом
// 0,35↔0,75 за 1,4 с, цвет accent → accent2 (5 с при подключении, 0,5 с иначе),
// бегущая дуга (оборот 0,45 с) во время подключения, надпись ≤ 180 px со сжатием до 12.
public sealed class ConnectRing : Control
{
    public event Action? Clicked;

    private Color _from, _to, _cur;
    private double _blendStart, _blendDur = 0.5;
    private readonly DateTime _t0 = DateTime.Now;
    private string _label = "Подключиться";
    private IBrush _labelBrush = Brushes.White;
    private bool _spinning;
    private double _labelSize = 26;
    private readonly DispatcherTimer _timer;

    public ConnectRing()
    {
        Width = 250; Height = 250;
        Cursor = new Cursor(StandardCursorType.Hand);
        _cur = _from = _to = Color.FromRgb(0, 255, 204);
        // ~60 кадров: пульс и дуга. Пока окно скрыто — таймер стоит.
        _timer = new DispatcherTimer(TimeSpan.FromMilliseconds(16), DispatcherPriority.Render, (_, _) => Tick());
        AttachedToVisualTree += (_, _) => _timer.Start();
        DetachedFromVisualTree += (_, _) => _timer.Stop();
        PointerReleased += (_, e) => { if (e.InitialPressMouseButton == MouseButton.Left) Clicked?.Invoke(); };
    }

    private double Now => (DateTime.Now - _t0).TotalSeconds;

    public void SetState(Color ring, bool connecting, string label, IBrush labelBrush, bool spinning, bool small)
    {
        if (ring != _to)
        {
            _from = _cur; _to = ring;
            _blendStart = Now;
            _blendDur = connecting ? 5.0 : 0.5;
        }
        _label = label; _labelBrush = labelBrush; _spinning = spinning;
        _labelSize = small ? 22 : 26;
    }

    private void Tick()
    {
        if (!IsEffectivelyVisible) return;
        var k = Math.Clamp((Now - _blendStart) / _blendDur, 0, 1);
        _cur = Color.FromRgb(
            (byte)(_from.R + (_to.R - _from.R) * k),
            (byte)(_from.G + (_to.G - _from.G) * k),
            (byte)(_from.B + (_to.B - _from.B) * k));
        InvalidateVisual();
    }

    public override void Render(DrawingContext dc)
    {
        var w = Bounds.Width; var h = Bounds.Height;
        if (w <= 0 || h <= 0) return;
        var c = new Point(w / 2, h / 2);
        var side = Math.Min(w, h);
        var r = side / 2 - 12;

        // Хит-зона на весь квадрат (иначе клик попадает только в линию).
        dc.DrawRectangle(Brushes.Transparent, null, new Rect(0, 0, w, h));

        // Свечение: радиальный градиент 86,5 % → 100 % радиуса, пульс.
        var pulse = 0.35 + 0.40 * (0.5 + 0.5 * Math.Sin(Now * 2 * Math.PI / 1.4));
        var glowR = side / 2;
        var inner = (r - 8) / glowR;
        var g = new RadialGradientBrush
        {
            Center = RelativePoint.Center, GradientOrigin = RelativePoint.Center,
            RadiusX = RelativeScalar.Parse("50%"), RadiusY = RelativeScalar.Parse("50%"),
            GradientStops =
            {
                new GradientStop(Color.FromArgb(0, _cur.R, _cur.G, _cur.B), Math.Max(0, inner)),
                new GradientStop(Color.FromArgb((byte)(pulse * 140), _cur.R, _cur.G, _cur.B), Math.Min(1, r / glowR)),
                new GradientStop(Color.FromArgb(0, _cur.R, _cur.G, _cur.B), 1.0),
            }
        };
        dc.DrawEllipse(g, null, c, glowR, glowR);

        // Окружность.
        dc.DrawEllipse(null, new Pen(new SolidColorBrush(_cur), 3), c, r, r);

        // Бегущая дуга.
        if (_spinning)
        {
            var a0 = (Now / 0.45 * 360) % 360 * Math.PI / 180;
            var a1 = a0 + 70 * Math.PI / 180;
            var p0 = new Point(c.X + r * Math.Cos(a0), c.Y + r * Math.Sin(a0));
            var p1 = new Point(c.X + r * Math.Cos(a1), c.Y + r * Math.Sin(a1));
            var geo = new StreamGeometry();
            using (var ctx = geo.Open())
            {
                ctx.BeginFigure(p0, false);
                ctx.ArcTo(p1, new Size(r, r), 0, false, SweepDirection.Clockwise);
                ctx.EndFigure(false);
            }
            dc.DrawGeometry(null, new Pen(Brushes.White, 4.2, lineCap: PenLineCap.Round), geo);
        }

        // Надпись (≤ 180 px, сжимается до 12).
        var size = _labelSize;
        FormattedText ft;
        do
        {
            ft = new FormattedText(_label, CultureInfo.CurrentUICulture, FlowDirection.LeftToRight,
                new Typeface(FontFamily.Default, FontStyle.Normal, FontWeight.SemiBold), size, _labelBrush);
            size -= 1;
        } while (ft.Width > 180 && size >= 12);
        dc.DrawText(ft, new Point(c.X - ft.Width / 2, c.Y - ft.Height / 2));
    }
}
