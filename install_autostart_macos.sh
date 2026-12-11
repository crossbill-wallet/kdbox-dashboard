#!/bin/sh
# Makes the Crossbill Mining Dashboard start at login on macOS and restart if it quits.
# Run from Terminal, in this folder:  sh install_autostart_macos.sh
# Running it again updates an earlier install; your miners are kept.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
APP="$HOME/.kdbox-dashboard"
PLIST="$HOME/Library/LaunchAgents/com.kdbox.dashboard.plist"
command -v python3 >/dev/null 2>&1 || { echo "python3 not found. Run: xcode-select --install"; exit 1; }
mkdir -p "$APP" "$HOME/Library/LaunchAgents"
chmod 700 "$APP"
# Copied out of Downloads because macOS blocks background programs from reading it.
cp "$HERE/kdbox_dashboard.py" "$APP/kdbox_dashboard.py"
if [ -f "$HERE/icon.png" ]; then cp "$HERE/icon.png" "$APP/icon.png"; fi
python3 - "$APP" "$PLIST" <<'PY'
import plistlib, sys
app, plist = sys.argv[1], sys.argv[2]
plistlib.dump({
    "Label": "com.kdbox.dashboard",
    "ProgramArguments": [sys.executable, app + "/kdbox_dashboard.py", "--no-browser"],
    "RunAtLoad": True,
    "KeepAlive": True,
    "StandardOutPath": app + "/dashboard.log",
    "StandardErrorPath": app + "/dashboard.log",
}, open(plist, "wb"))
PY
launchctl bootout "gui/$(id -u)/com.kdbox.dashboard" 2>/dev/null || true
launchctl bootstrap "gui/$(id -u)" "$PLIST"
echo "Installed. Dashboard: http://127.0.0.1:8765  (bookmark it)"
open "http://127.0.0.1:8765" 2>/dev/null || true
