#!/bin/bash
# Make the attack script runnable. Student launches:
#     python3 ~/slowloris.py
chmod +x /home/ubuntu/slowloris.py 2>/dev/null
# Ensure route to victim via monitor (also set in rc.local).
echo "$1" | sudo -S route add -net 172.25.2.0/24 gw 172.25.1.1 2>/dev/null || true
