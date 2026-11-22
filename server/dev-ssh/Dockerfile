# Lokalni "VPS" za razvoj: SSH server s istim korisnikom i pravima kao na pravom serveru.
# Samo za lokalno testiranje, nikad se ne pokreće na serveru.
FROM alpine:3.22

# Zaključan račun (!) sshd odbija i za prijavu ključem, a * znači "bez lozinke".
RUN apk add --no-cache openssh-server sudo docker-cli \
    && ssh-keygen -A \
    && adduser -D -s /bin/sh logsentry \
    && echo "logsentry:*" | chpasswd -e \
    && { grep -q '^@includedir /etc/sudoers.d' /etc/sudoers \
         || echo '@includedir /etc/sudoers.d' >> /etc/sudoers; }

COPY sshd_config /etc/ssh/sshd_config.d/10-hardening.conf
COPY sudoers /etc/sudoers.d/logsentry
COPY entrypoint.sh /entrypoint.sh
RUN chmod 440 /etc/sudoers.d/logsentry && visudo -cf /etc/sudoers.d/logsentry \
    && chmod 755 /entrypoint.sh

EXPOSE 22
ENTRYPOINT ["/entrypoint.sh"]
