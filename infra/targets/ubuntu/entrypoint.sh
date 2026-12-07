#!/bin/sh
set -eu
mkdir -p /home/testuser/.ssh
cat /keys/id_ed25519.pub > /home/testuser/.ssh/authorized_keys
chmod 700 /home/testuser/.ssh
chmod 600 /home/testuser/.ssh/authorized_keys
chown -R testuser:testuser /home/testuser/.ssh
/usr/sbin/sshd -E /var/log/auth.log
exec tail -f /dev/null
