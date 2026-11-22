#!/bin/sh
set -eu

# Javni ključ montira se izvana. Kopira se da vlasnik i prava budu ona koja sshd traži.
if [ ! -s /keys/authorized_keys ]; then
    echo "Nema javnog ključa u /keys/authorized_keys (vidi LOGSENTRY_DEV_PUBKEY u .env)" >&2
    exit 1
fi
install -d -m 700 -o logsentry -g logsentry /home/logsentry/.ssh
install -m 600 -o logsentry -g logsentry /keys/authorized_keys /home/logsentry/.ssh/authorized_keys

exec /usr/sbin/sshd -D -e
