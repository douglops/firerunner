# cf-terraforming custom ruleset: draft tests, then run them.
# Regenerate with: make demos
Output docs/demo/terraform.gif

Require firerunner

Set Shell "bash"
Set FontFamily "JetBrains Mono"
Set FontSize 16
Set LineHeight 1.1
Set Width 1200
Set Height 1080
Set Padding 12
Set Theme "Catppuccin Mocha"
Set TypingSpeed 12ms
Set Framerate 10
Set PlaybackSpeed 1
Set CursorBlink false

Hide
Type@1ms "export PS1='$ '"
Enter
Type@1ms "unset CLOUDFLARE_API_TOKEN"
Enter
Type@1ms "rm -rf docs/demo/.out/tf"
Enter
Type@1ms "clear"
Enter
Show

Type "firerunner init --from testdata/terraform/cf-terraforming/custom.v5.tf --zone shop.example.com docs/demo/.out/tf"
Sleep 300ms
Enter
Sleep 2.5s

Type "firerunner test docs/demo/.out/tf"
Sleep 250ms
Enter
Sleep 6s
