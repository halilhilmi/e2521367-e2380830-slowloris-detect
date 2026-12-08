#!/bin/bash
#
# Configure Apache prefork with a deliberately small worker pool so Slowloris
# can exhaust it. mod_reqtimeout (the defense) stays DISABLED until the student
# runs mitigate_on.sh. The container user password is $1.
#
PW="$1"

echo "$PW" | sudo -S a2dismod -f mpm_event  >/dev/null 2>&1
echo "$PW" | sudo -S a2dismod -f mpm_worker >/dev/null 2>&1
echo "$PW" | sudo -S a2enmod mpm_prefork    >/dev/null 2>&1

echo "$PW" | sudo -S tee /etc/apache2/mods-available/mpm_prefork.conf >/dev/null <<'EOF'
<IfModule mpm_prefork_module>
    StartServers             5
    MinSpareServers          5
    MaxSpareServers          10
    MaxRequestWorkers        20
    MaxConnectionsPerChild   0
</IfModule>
EOF

# Enable server-status so students can observe parked workers (lab subnet only).
echo "$PW" | sudo -S a2enmod status >/dev/null 2>&1
echo "$PW" | sudo -S tee /etc/apache2/mods-available/status.conf >/dev/null <<'EOF'
<IfModule mod_status.c>
    <Location /server-status>
        SetHandler server-status
        Require ip 172.25.0.0/16
    </Location>
    ExtendedStatus On
</IfModule>
EOF

# Defense off at baseline.
echo "$PW" | sudo -S a2dismod reqtimeout >/dev/null 2>&1

# Simple index page.
echo "$PW" | sudo -S tee /var/www/html/index.html >/dev/null <<'EOF'
<html><body><h1>slowloris-detect victim</h1><p>OK</p></body></html>
EOF

echo "$PW" | sudo -S systemctl enable apache2 >/dev/null 2>&1
echo "$PW" | sudo -S systemctl restart apache2

# Ensure return route exists even if rc.local raced.
echo "$PW" | sudo -S route add -net 172.25.1.0/24 gw 172.25.2.1 2>/dev/null || true
