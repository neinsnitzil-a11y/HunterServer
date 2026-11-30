#!/usr/bin/env bash
# The account server's storage at a glance: the master folder, disk use, users, how much is promised vs. used
# (overselling), and how many more people fit at today's average. Safe to run while the server is running.
DEST=/opt/codhunter-server
cd "$DEST" && exec runuser -u codhunter -- "$(command -v node)" "$DEST/server.js" --storage
