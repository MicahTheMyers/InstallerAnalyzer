using System.IO;
using System.Windows;
using System.Windows.Media;
using System.Xml;
using ICSharpCode.AvalonEdit;
using ICSharpCode.AvalonEdit.Highlighting;
using ICSharpCode.AvalonEdit.Highlighting.Xshd;

namespace InstallerAnalyzer;

public sealed class ScriptTextEditor : TextEditor
{
    private static readonly IHighlightingDefinition Dark = CreateHighlighting("#83B86B", "#FF9D73", "#65CDFA", "#DF9EE4", "#FFDD85", "#B5CEA8");
    private static readonly IHighlightingDefinition Light = CreateHighlighting("#427235", "#9B3211", "#005F88", "#7A287E", "#785200", "#365824");

    public ScriptTextEditor()
    {
        Options.ConvertTabsToSpaces = false;
        SyntaxHighlighting = Dark;
    }

    protected override void OnPropertyChanged(DependencyPropertyChangedEventArgs e)
    {
        base.OnPropertyChanged(e);
        if (e.Property == BackgroundProperty && e.NewValue is SolidColorBrush background)
        {
            var color = background.Color;
            var brightness = 0.2126 * color.R + 0.7152 * color.G + 0.0722 * color.B;
            SyntaxHighlighting = brightness >= 140 ? Light : Dark;
        }
    }

    private static IHighlightingDefinition CreateHighlighting(string comment, string literal,
        string variable, string keyword, string command, string number)
    {
        using var source = new StringReader($$"""
            <SyntaxDefinition name="PowerShell" xmlns="http://icsharpcode.net/sharpdevelop/syntaxdefinition/2008">
              <Color name="Comment" foreground="{{comment}}" />
              <Color name="String" foreground="{{literal}}" />
              <Color name="Variable" foreground="{{variable}}" />
              <Color name="Keyword" foreground="{{keyword}}" fontWeight="bold" />
              <Color name="Command" foreground="{{command}}" />
              <Color name="Number" foreground="{{number}}" />
              <RuleSet ignoreCase="true">
                <Span color="Comment" multiline="true" begin="&lt;#" end="#&gt;" />
                <Span color="Comment" begin="#" />
                <Span color="String" multiline="true" begin="@&quot;\s*$" end="^&quot;@" />
                <Span color="String" multiline="true" begin="@'\s*$" end="^'@" />
                <Rule color="String">&quot;(?:`.|[^&quot;`])*&quot;?</Rule>
                <Rule color="String">'(?:''|[^'])*'?</Rule>
                <Rule color="Variable">\$(?:\{[^}]+\}|[A-Za-z_][A-Za-z0-9_:]*|[?^$])</Rule>
                <Keywords color="Keyword">
                  <Word>if</Word><Word>else</Word><Word>elseif</Word><Word>switch</Word><Word>default</Word>
                  <Word>throw</Word><Word>foreach</Word><Word>for</Word><Word>while</Word><Word>do</Word>
                  <Word>return</Word><Word>param</Word><Word>function</Word><Word>try</Word><Word>catch</Word>
                  <Word>finally</Word><Word>break</Word><Word>continue</Word><Word>exit</Word>
                </Keywords>
                <Rule color="Command">\b[A-Za-z]+-[A-Za-z][A-Za-z0-9]*\b</Rule>
                <Rule color="Number">\b(?:0x[0-9a-f]+|[0-9]+(?:\.[0-9]+)?)\b</Rule>
              </RuleSet>
            </SyntaxDefinition>
            """);
        using var reader = XmlReader.Create(source);
        return HighlightingLoader.Load(reader, HighlightingManager.Instance);
    }
}
