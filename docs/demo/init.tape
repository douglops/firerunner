# Starter project, then tests drafted from the shop ruleset.
# Regenerate with: make demos
Output docs/demo/init.gif

Require firerunner

Set Shell "bash"
Set FontFamily "JetBrains Mono"
Set FontSize 16
Set LineHeight 1.1
Set Width 1100
Set Height 640
Set Padding 18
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
Type@1ms "rm -rf docs/demo/.out"
Enter
Type@1ms "clear"
Enter
Show

Type "firerunner init docs/demo/.out/starter"
Sleep 250ms
Enter
Sleep 2s

Type "firerunner init --from examples/shop.ruleset.yaml docs/demo/.out/shop"
Sleep 250ms
Enter
Sleep 2.5s

Type "firerunner test docs/demo/.out/shop"
Sleep 250ms
Enter
Sleep 5s
