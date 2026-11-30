using System.ComponentModel;
using System.Diagnostics;
using System.Text.RegularExpressions;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Documents;
using System.Windows.Navigation;
using System.Windows.Media;
using System.Runtime.InteropServices;
using InstallerAnalyzer.Services;

namespace InstallerAnalyzer;

public sealed class AiMessageText : TextBlock
{
    private static readonly Regex InlineMarkup = new(
        @"(?<code>`[^`]+`)|\*\*(?<bold>[^*]+)\*\*|\[(?<label>[^\]\r\n]+)\]\((?:<(?<target>[^<>\s]+)>|(?<target>(?:[^\s()<>]|\([^\s()<>]*\))+))\)|(?<bare>https?://[^\s<>""']+)",
        RegexOptions.IgnoreCase | RegexOptions.CultureInvariant | RegexOptions.NonBacktracking);
    private static readonly Regex Heading = new(@"^#{1,6}\s+");
    private static readonly Regex Bullet = new(@"^(\s*)[-*+]\s+");
    private static readonly FontFamily CodeFont = new("Cascadia Mono, Consolas");

    public static readonly DependencyProperty FormattedTextProperty = DependencyProperty.Register(
        nameof(FormattedText), typeof(string), typeof(AiMessageText),
        new PropertyMetadata("", (element, args) => ((AiMessageText)element).ShowFormattedText((string?)args.NewValue ?? "", false)));

    public string FormattedText
    {
        get => (string)GetValue(FormattedTextProperty);
        set => SetValue(FormattedTextProperty, value);
    }

    public static readonly DependencyProperty MessageProperty = DependencyProperty.Register(
        nameof(Message), typeof(AiChatTurn), typeof(AiMessageText),
        new PropertyMetadata(null, (element, args) => ((AiMessageText)element).ShowMessage((AiChatTurn?)args.NewValue)));

    public AiChatTurn? Message
    {
        get => (AiChatTurn?)GetValue(MessageProperty);
        set => SetValue(MessageProperty, value);
    }

    private void ShowMessage(AiChatTurn? message)
    {
        Inlines.Clear();
        if (message is null) return;
        if (message.Role != "AI Assist")
        {
            Inlines.Add(new Run(message.Text));
            return;
        }

        ShowFormattedText(message.Text, true);
    }

    private void ShowFormattedText(string text, bool copyActions)
    {
        Inlines.Clear();
        if (text.Length == 0) return;
        var lines = text.ReplaceLineEndings("\n").Split('\n');
        for (var i = 0; i < lines.Length; i++)
        {
            if (i > 0) Inlines.Add(new LineBreak());
            var line = lines[i];
            if (IsFence(line))
            {
                var start = ++i;
                while (i < lines.Length && !IsFence(lines[i])) i++;
                var code = string.Join("\n", lines, start, i - start);
                Inlines.Add(CodeRun(code));
                if (copyActions && code.Length > 0)
                {
                    Inlines.Add(new LineBreak());
                    AddCopyButton("Copy code", code);
                }
                continue;
            }

            var heading = Heading.Match(line);
            if (heading.Success)
            {
                var title = new Bold { FontSize = 15 };
                AddInlineMarkup(title.Inlines, line[heading.Length..]);
                Inlines.Add(title);
            }
            else AddInlineMarkup(Inlines, Bullet.Replace(line, "$1• "));
        }
        if (copyActions)
        {
            Inlines.Add(new LineBreak());
            AddCopyButton("Copy reply", text);
        }
    }

    private static bool IsFence(string line) => line.TrimStart().StartsWith("```", StringComparison.Ordinal);

    private static Run CodeRun(string text)
    {
        var run = new Run(text) { FontFamily = CodeFont };
        run.SetResourceReference(BackgroundProperty, "CodeBg");
        return run;
    }

    private void AddCopyButton(string label, string text)
    {
        var copy = new Button { Content = label, Padding = new Thickness(6, 2, 6, 2), FontSize = 11, Margin = new Thickness(0, 4, 0, 2) };
        copy.Click += (_, _) =>
        {
            try { Clipboard.SetText(text); copy.Content = "Copied"; }
            catch (ExternalException) { copy.Content = "Copy failed — retry"; }
        };
        Inlines.Add(new InlineUIContainer(copy));
    }

    private void AddInlineMarkup(InlineCollection inlines, string text)
    {
        var position = 0;
        foreach (Match match in InlineMarkup.Matches(text))
        {
            if (match.Groups["code"].Success || match.Groups["bold"].Success)
            {
                inlines.Add(new Run(text[position..match.Index]));
                if (match.Groups["code"].Success) inlines.Add(CodeRun(match.Value[1..^1]));
                else
                {
                    var bold = new Bold();
                    AddInlineMarkup(bold.Inlines, match.Groups["bold"].Value);
                    inlines.Add(bold);
                }
                position = match.Index + match.Length;
                continue;
            }
            var markdown = match.Groups["target"].Success;
            var target = markdown ? match.Groups["target"].Value : TrimUrlPunctuation(match.Value);
            if (!TryWebUri(target, out var uri)) continue;
            inlines.Add(new Run(text[position..match.Index]));
            var hyperlink = new Hyperlink(new Run(markdown ? match.Groups["label"].Value : target))
            {
                NavigateUri = uri,
                ToolTip = uri.AbsoluteUri
            };
            hyperlink.SetResourceReference(ForegroundProperty, "Link");
            hyperlink.RequestNavigate += OpenWebLink;
            inlines.Add(hyperlink);
            position = match.Index + (markdown ? match.Length : target.Length);
        }
        inlines.Add(new Run(text[position..]));
    }

    private static string TrimUrlPunctuation(string text)
    {
        var length = text.Length;
        var parentheses = text.Count(c => c == ')') - text.Count(c => c == '(');
        while (length > 0)
        {
            var character = text[length - 1];
            if (character == ')' && parentheses > 0) parentheses--;
            else if (character is not ('.' or ',' or ';' or ':' or '!' or '?' or ']' or '}' or '*' or (char)96)) break;
            length--;
        }
        return text[..length];
    }

    private static bool TryWebUri(string value, out Uri uri)
    {
        uri = null!;
        if (!Uri.TryCreate(value, UriKind.Absolute, out var parsed) || !parsed.IsWellFormedOriginalString() ||
            parsed.Scheme is not ("http" or "https") || parsed.Host.Length == 0 || parsed.UserInfo.Length != 0)
            return false;
        uri = parsed;
        return true;
    }

    private void OpenWebLink(object sender, RequestNavigateEventArgs e)
    {
        e.Handled = true;
        if (!TryWebUri(e.Uri.OriginalString, out var uri)) return;
        try { Process.Start(new ProcessStartInfo(uri.AbsoluteUri) { UseShellExecute = true }); }
        catch (Win32Exception) { MessageBox.Show("Windows could not open this link in the default browser.", "AI Assist"); }
    }
}
