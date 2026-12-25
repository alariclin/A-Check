#!/bin/bash
# A-Check.app Contents/MacOS/A-Check (CFBundleExecutable).
# Double-click (Finder, no tty, no args): open Terminal running the
# bundled universal binary in the interactive menu — baseline .app
# behavior. Invoked from a terminal or with args: exec directly,
# passing args and exit code through.
set -u
# LANG fallback must reach the Terminal shell, not just this
# process (sweep-A A4, same scheme as the root .app launcher):
# _LANG_FALLBACK marks that we invented the value, so the inner
# shell only fills it in when it has no locale of its own.
_LANG_FALLBACK=0
case "${LANG:-}" in
    ""|C|POSIX) export LANG="en_US.UTF-8"; _LANG_FALLBACK=1 ;;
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
if ! osascript - "$BIN" "$LANG" "$_LANG_FALLBACK" <<'APPLESCRIPT'
on run argv
    set binPath to item 1 of argv
    set langVal to item 2 of argv
    set langFallback to item 3 of argv
    set langPrefix to ""
    set envPart to "/usr/bin/env FORCE_COLOR=1"
    if langFallback is "1" then
        set langPrefix to "case \"${LANG:-}\" in ''|C|POSIX) export LANG=" & quoted form of langVal & ";; esac; "
    else
        set envPart to envPart & " LANG=" & quoted form of langVal
    end if
    set innerCmd to langPrefix & envPart & " " & quoted form of binPath
    tell application "Terminal"
        activate
        -- Terminal runs the login shell, which may be tcsh/fish:
        -- a bare "FORCE_COLOR=1 cmd" prefix is a syntax error
        -- there (A4). Wrap in /bin/sh -c so the POSIX inner
        -- command always runs under sh.
        do script "/bin/sh -c " & quoted form of innerCmd
    end tell
end run
APPLESCRIPT
then
    # -1743 = automation permission denied; anything else generic.
    osascript -e 'display alert "A-Check" message "Could not open Terminal. Allow automation for A-Check in System Settings > Privacy & Security > Automation, or run acheck-bin from a terminal. / 无法打开 Terminal：请在系统设置>隐私与安全性>自动化中允许 A-Check，或在终端直接运行。"' >/dev/null 2>&1 || true
    exit 1
fi
exit 0
