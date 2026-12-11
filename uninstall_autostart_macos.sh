#!/bin/sh
# Stops the Crossbill Mining Dashboard from starting at login. Saved miners are kept.
launchctl bootout "gui/$(id -u)/com.kdbox.dashboard" 2>/dev/null || true
rm -f "$HOME/Library/LaunchAgents/com.kdbox.dashboard.plist"
echo "Autostart removed. To also erase saved miners and passwords, delete the folder ~/.kdbox-dashboard"
