# testdata/diff: nikto and /admin change verdict, and dead-admin is newly shadowed.
# Regenerate with: make demos
Output docs/demo/diff.gif

Require firerunner

Set Shell "bash"
Set FontFamily "JetBrains Mono"
Set FontSize 16
Set LineHeight 1.1
Set Width 1200
Set Height 600
Set Padding 10
Set Theme "Catppuccin Mocha"
Set TypingSpeed 14ms
Set Framerate 10
Set PlaybackSpeed 1
Set CursorBlink false

Hide
Type@1ms "export PS1='$ '"
Enter
Type@1ms "unset CLOUDFLARE_API_TOKEN"
Enter
Type@1ms "clear"
Enter
Show

Type "firerunner diff --base testdata/diff/base --head testdata/diff/head testdata/diff/traffic.yaml"
Sleep 300ms
Enter
Sleep 9s
