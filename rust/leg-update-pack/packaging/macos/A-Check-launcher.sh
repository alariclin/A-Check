#!/bin/bash
# A-Check.app Contents/MacOS/A-Check (CFBundleExecutable).
# Double-click (Finder, no tty, no args): open Terminal running the
# bundled universal binary in the interactive menu — baseline .app
# behavior. Invoked from a terminal or with args: exec directly,
# passing args and exit code through.
set -u
case "${LANG:-}" in
    ""|C|POSIX) export LANG="en_US.UTF-8" ;;
esac
_D="$(dirname "$0"; printf 'x')"; _D="${_D%x}"; _D="${_D%$'\n'}"
DIR="$(cd "$_D" && { pwd; printf 'x'; })" || exit 1
DIR="${DIR%x}"; DIR="${DIR%$'\n'}"
BIN="$DIR/acheck-bin"
if [ ! -f "$BIN" ] || [ ! -x "$BIN" ]; then
    echo "A-Check binary missing: $BIN" >&2
    exit 1
fi
if [ "$#" -gt 0 ] || [ -t 0 ]; then
    exec "$BIN" "$@"
fi
# Finder launch: hand off to Terminal. Paths go through osascript argv
# + quoted form, never string-interpolated into AppleScript source.
if ! osascript - "$BIN" <<'APPLESCRIPT'
on run argv
    set binPath to item 1 of argv
    tell application "Terminal"
        activate
        do script "FORCE_COLOR=1 " & quoted form of binPath
    end tell
end run
APPLESCRIPT
then
    # -1743 = automation permission denied; anything else generic.
    osascript -e 'display alert "A-Check" message "Could not open Terminal. Allow automation for A-Check in System Settings > Privacy & Security > Automation, or run acheck-bin from a terminal. / 无法打开 Terminal：请在系统设置>隐私与安全性>自动化中允许 A-Check，或在终端直接运行。"' >/dev/null 2>&1 || true
    exit 1
fi
exit 0
