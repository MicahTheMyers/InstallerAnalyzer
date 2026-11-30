using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Shapes;
using System.Windows.Threading;

namespace InstallerAnalyzer;

internal partial class PackageTrailWindow : Window
{
    private enum GameState { Ready, Running, Paused, Lost, Won }

    private const int Columns = 18;
    private const int Rows = 15;
    private const int CellSize = 22;
    private readonly MainWindow _owner;
    private readonly DispatcherTimer _timer = new() { Interval = TimeSpan.FromMilliseconds(150) };
    private readonly List<(int X, int Y)> _trail = new();
    private (int X, int Y) _direction, _nextDirection;
    private (int X, int Y) _package;
    private bool _turnQueued;
    private GameState _state;

    public PackageTrailWindow(MainWindow owner)
    {
        InitializeComponent();
        _owner = owner;
        Owner = owner;
        Resources.MergedDictionaries.Add(owner.Resources);
        Width = Math.Min(Width, SystemParameters.WorkArea.Width);
        Height = Math.Min(Height, SystemParameters.WorkArea.Height);
        Board.Width = Columns * CellSize;
        Board.Height = Rows * CellSize;
        _timer.Tick += (_, _) => Advance();
        Deactivated += (_, _) =>
        {
            if (_state == GameState.Running)
                SetState(GameState.Paused);
        };
        Closed += (_, _) => _timer.Stop();
        Reset();
    }

    private void Reset()
    {
        _trail.Clear();
        for (var offset = 0; offset < 3; offset++)
            _trail.Add((Columns / 2 - offset, Rows / 2));

        _direction = _nextDirection = (1, 0);
        _turnQueued = false;
        PlacePackage();
        SetState(GameState.Ready);
        DrawBoard();
    }

    private void SetState(GameState state)
    {
        _state = state;
        _timer.IsEnabled = state == GameState.Running;
        GameStatus.Text = state switch
        {
            GameState.Ready => "Collect packages and avoid your trail.",
            GameState.Running => "Collecting packages",
            GameState.Paused => "Paused",
            GameState.Lost => "Game over",
            GameState.Won => "You filled the board!",
            _ => ""
        };
        PlayButton.Content = state switch
        {
            GameState.Running => "Pause",
            GameState.Paused => "Resume",
            GameState.Lost or GameState.Won => "Play again",
            _ => "Play"
        };
    }

    private void PlacePackage()
    {
        var freeCells = new List<(int X, int Y)>();
        for (var y = 0; y < Rows; y++)
        for (var x = 0; x < Columns; x++)
        {
            if (!_trail.Contains((x, y)))
                freeCells.Add((x, y));
        }

        _package = freeCells[Random.Shared.Next(freeCells.Count)];
    }

    private void Advance()
    {
        if (_state != GameState.Running)
            return;

        _direction = _nextDirection;
        _turnQueued = false;
        var head = _trail[0];
        var next = (X: head.X + _direction.X, Y: head.Y + _direction.Y);
        var collected = next == _package;
        // The tail vacates its cell on this tick unless the trail grows.
        var occupied = _trail.IndexOf(next);
        if (next.X < 0 || next.X >= Columns || next.Y < 0 || next.Y >= Rows ||
            (occupied >= 0 && (collected || occupied != _trail.Count - 1)))
        {
            SetState(GameState.Lost);
            return;
        }

        if (!collected)
            _trail.RemoveAt(_trail.Count - 1);
        _trail.Insert(0, next);

        if (collected && _owner.TryUnlockHackerTheme(_trail.Count - 3))
            UnlockNotice.Visibility = Visibility.Visible;

        if (_trail.Count == Columns * Rows)
            SetState(GameState.Won);
        else if (collected)
            PlacePackage();

        DrawBoard();
    }

    private void DrawBoard()
    {
        Board.Children.Clear();
        if (_state != GameState.Won)
        {
            DrawCell(_package, "Text", 14, 3);
            DrawCell(_package, "InputBg", 5, 1);
        }

        for (var index = _trail.Count - 1; index >= 0; index--)
            DrawCell(_trail[index], "Accent", index == 0 ? 20 : 17, 5);

        DrawCell(_trail[0], "PrimaryText", 5, 2);
        ScoreText.Text = $"Packages: {_trail.Count - 3}";
    }

    private void DrawCell((int X, int Y) cell, string brushKey, double size, double radius)
    {
        var tile = new Rectangle { Width = size, Height = size, RadiusX = radius, RadiusY = radius };
        tile.SetResourceReference(Shape.FillProperty, brushKey);
        var inset = (CellSize - size) / 2;
        Canvas.SetLeft(tile, cell.X * CellSize + inset);
        Canvas.SetTop(tile, cell.Y * CellSize + inset);
        Board.Children.Add(tile);
    }

    protected override void OnPreviewKeyDown(System.Windows.Input.KeyEventArgs e)
    {
        base.OnPreviewKeyDown(e);
        if (e.Key == Key.Escape)
        {
            e.Handled = true;
            Close();
            return;
        }

        if (e.Key == Key.Space)
        {
            e.Handled = true;
            if (!e.IsRepeat)
                TogglePlay();
            return;
        }

        var next = e.Key switch
        {
            Key.Up or Key.W => (0, -1),
            Key.Down or Key.S => (0, 1),
            Key.Left or Key.A => (-1, 0),
            Key.Right or Key.D => (1, 0),
            _ => (0, 0)
        };
        if (next == (0, 0))
            return;

        e.Handled = true;
        if (_state == GameState.Ready)
            SetState(GameState.Running);
        if (_state == GameState.Running && !_turnQueued &&
            next != _direction && next != (-_direction.X, -_direction.Y))
        {
            _nextDirection = next;
            _turnQueued = true;
        }
    }

    private void TogglePlay()
    {
        if (_state == GameState.Running)
        {
            SetState(GameState.Paused);
            return;
        }

        if (_state is GameState.Lost or GameState.Won)
            Reset();
        SetState(GameState.Running);
    }

    private void Play_Click(object sender, RoutedEventArgs e) => TogglePlay();
    private void Restart_Click(object sender, RoutedEventArgs e) => Reset();
    private void Close_Click(object sender, RoutedEventArgs e) => Close();
}
