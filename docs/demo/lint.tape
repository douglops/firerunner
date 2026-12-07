# dead-admin repeats block-admin's expression, and block terminates.
# Regenerate with: make demos
Output docs/demo/lint.gif

Require firerunner

Set Shell "bash"
Set FontFamily "JetBrains Mono"
Set FontSize 16
Set LineHeight 1.1
Set Width 1200
Set Height 460
Set Padding 10
Set Theme "Catppuccin Mocha"
Set TypingSpeed 16ms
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

Type "sed -n 18,23p testdata/diff/head/ruleset.yaml"
Sleep 300ms
Enter
Sleep 3s

Type "firerunner lint testdata/diff/head"
Sleep 300ms
Enter
Sleep 6s
