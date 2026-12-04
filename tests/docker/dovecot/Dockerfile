FROM alpine:3.20

RUN apk add --no-cache dovecot dovecot-pigeonhole-plugin \
    && adduser -D -u 1000 -h /srv/mail vmail \
    && mkdir -p /srv/mail/alice@example.test /srv/mail/bob@example.test \
    && chown -R vmail:vmail /srv/mail

COPY dovecot.conf /etc/dovecot/dovecot.conf
COPY users /etc/dovecot/users

EXPOSE 143 4190

CMD ["/usr/sbin/dovecot", "-F"]
