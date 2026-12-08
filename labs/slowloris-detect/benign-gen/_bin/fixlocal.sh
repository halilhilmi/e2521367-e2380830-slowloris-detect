#!/bin/bash
# Make the benign traffic generator runnable. Student launches:
#     python3 ~/clients.py baseline|during|after
chmod +x /home/ubuntu/clients.py 2>/dev/null
echo "$1" | sudo -S route add -net 172.25.2.0/24 gw 172.25.1.1 2>/dev/null || true
