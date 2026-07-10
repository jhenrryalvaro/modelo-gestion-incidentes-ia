FROM vulnerables/web-dvwa:latest

ARG WAZUH_MANAGER=wazuh.manager
ARG WAZUH_AGENT_VERSION=4.7.3-1

# vulnerables/web-dvwa is Debian 9 (stretch), which is EOL — its repos
# were moved to archive.debian.org and are no longer signed.
RUN sed -i \
      -e 's|deb.debian.org|archive.debian.org|g' \
      -e 's|security.debian.org|archive.debian.org|g' \
      -e '/stretch-updates/d' -e '/stretch\/updates/d' \
      /etc/apt/sources.list && \
    apt-get update -o Acquire::Check-Valid-Until=false --allow-unauthenticated && \
    apt-get install -y --allow-unauthenticated \
      curl gnupg2 ca-certificates apt-transport-https && \
    curl -s https://packages.wazuh.com/key/GPG-KEY-WAZUH | \
      gpg --no-default-keyring --keyring gnupg-ring:/usr/share/keyrings/wazuh.gpg --import && \
    chmod 644 /usr/share/keyrings/wazuh.gpg && \
    echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" \
      > /etc/apt/sources.list.d/wazuh.list && \
    apt-get update -o Acquire::Check-Valid-Until=false --allow-unauthenticated && \
    WAZUH_MANAGER=${WAZUH_MANAGER} apt-get install -y --allow-unauthenticated wazuh-agent=${WAZUH_AGENT_VERSION} && \
    sed -i 's/<protocol>tcp<\/protocol>/<protocol>udp<\/protocol>/' /var/ossec/etc/ossec.conf && \
    apt-get clean && rm -rf /var/lib/apt/lists/*

COPY entrypoint.sh /dvwa-entrypoint.sh
RUN chmod +x /dvwa-entrypoint.sh

ENTRYPOINT ["/dvwa-entrypoint.sh"]
