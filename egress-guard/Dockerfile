# Firewall sidecar: owns the network namespace the worker shares and the only
# NET_ADMIN in the stack. See egress-guard.sh.
FROM alpine:3.23@sha256:469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2
RUN apk upgrade --no-cache && apk add --no-cache iptables ip6tables
COPY blocked.txt /etc/egress-guard/blocked.txt
COPY egress-guard.sh /usr/local/bin/egress-guard
COPY check.sh /usr/local/bin/egress-check
RUN chmod 0755 /usr/local/bin/egress-guard /usr/local/bin/egress-check
ENTRYPOINT ["/usr/local/bin/egress-guard"]
