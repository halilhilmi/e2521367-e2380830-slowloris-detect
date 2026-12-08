#!/bin/bash
# Make detector/analyze runnable. Student launches:
#     sudo python3 ~/detector.py
#     python3 ~/analyze.py
chmod +x /home/ubuntu/detector.py /home/ubuntu/analyze.py 2>/dev/null
# Make sure forwarding is on even if rc.local raced.
echo "$1" | sudo -S sysctl -w net.ipv4.ip_forward=1 >/dev/null
echo "$1" | sudo -S iptables -P FORWARD ACCEPT
# Writable log path for root-run detector writing to ubuntu's home.
touch /home/ubuntu/detector.log
echo "$1" | sudo -S chown ubuntu:ubuntu /home/ubuntu/detector.log
echo "$1" | sudo -S chmod 666 /home/ubuntu/detector.log
