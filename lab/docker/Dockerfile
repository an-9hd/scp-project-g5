FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates openssl nginx \
    strongswan-swanctl charon-systemd \
    libcharon-extra-plugins libcharon-extauth-plugins \
    libstrongswan-extra-plugins libstrongswan-standard-plugins \
    tcpdump tshark nmap curl git \
    iproute2 iputils-ping iptables net-tools procps \
    dnsutils bsdextrautils \
    python3 python3-cryptography python3-pytest \
    && rm -rf /var/lib/apt/lists/*

RUN git clone --depth 1 --branch 3.2 https://github.com/testssl/testssl.sh.git /opt/testssl.sh \
    && ln -s /opt/testssl.sh/testssl.sh /usr/local/bin/testssl.sh

WORKDIR /work
CMD ["bash"]