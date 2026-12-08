#!/bin/bash
# Enable Slowloris mitigation on the victim:
#   * mod_reqtimeout -- reaps connections that never finish their headers;
#   * iptables connlimit -- caps concurrent connections per source IP.
#
# Tuned so honest-slow clients (complete a request in under ~10s, hold only a
# few sockets) survive, while Incomplete Slowloris sockets are reaped and a
# single source cannot fill MaxRequestWorkers (20).
#
# Run AFTER observing that the baseline attack degrades availability.

sudo tee /etc/apache2/mods-available/reqtimeout.conf >/dev/null <<'EOF'
<IfModule reqtimeout_module>
    # Initial header budget 8s, then allow more time only if data keeps arriving.
    # No MinRate floor: honest-slow sends a few dozen bytes with 1s gaps.
    RequestReadTimeout header=8-20,MinRate=1 body=10,MinRate=1
</IfModule>
EOF
sudo a2enmod reqtimeout >/dev/null 2>&1
sudo systemctl restart apache2

# Cap concurrent connections to :80 from any single source.
# Above honest-slow pool (~8) and below MaxRequestWorkers (20) and the smallest
# parameterized attack N (30).
sudo iptables -C INPUT -p tcp --syn --dport 80 \
    -m connlimit --connlimit-above 12 --connlimit-mask 32 -j REJECT \
    --reject-with tcp-reset 2>/dev/null \
 || sudo iptables -A INPUT -p tcp --syn --dport 80 \
    -m connlimit --connlimit-above 12 --connlimit-mask 32 -j REJECT \
    --reject-with tcp-reset

echo "mitigation enabled (mod_reqtimeout + per-IP connection cap=12)"
echo "MITIGATION_ON" >> "$HOME/mitigation.log"
