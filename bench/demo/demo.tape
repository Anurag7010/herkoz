# vhs bench/demo/demo.tape   (from the repository root; runs `claude -p` once)
Output docs/demo.gif
Set Shell "bash"
Set FontSize 15
Set Width 1000
Set Height 480
Set Padding 16
Set TypingSpeed 30ms
Env PS1 "$ "

Type "uv run python bench/demo/gif.py"
Enter
Wait+Screen@180s /collector: \d+ requests/
Sleep 6s
