ARG BASE=debian:12
FROM ${BASE}
SHELL ["/bin/sh", "-c"]
ARG DISTRO
ENV PKG_CONFIG_PATH=/opt/openssl111/lib/pkgconfig:/usr/local/lib/pkgconfig:/usr/local/lib64/pkgconfig
ENV LD_LIBRARY_PATH=/opt/openssl111/lib:/usr/local/lib:/usr/local/lib64
ENV CARGO_HOME=/root/.cargo RUSTUP_HOME=/root/.rustup PATH=/root/.cargo/bin:$PATH
RUN if [ "$DISTRO" = centos7 ]; then \
      sed -i 's/^mirrorlist=/#mirrorlist=/;s|^#baseurl=http://mirror.centos.org/centos/$releasever|baseurl=https://archive.kernel.org/centos-vault/7.9.2009|' /etc/yum.repos.d/CentOS-*.repo && \
      yum install -y epel-release && \
      sed -i 's/^metalink=/#metalink=/;s|^#baseurl=http://download.fedoraproject.org/pub/epel/7|baseurl=https://archives.fedoraproject.org/pub/archive/epel/7|' /etc/yum.repos.d/epel*.repo && \
      yum install -y gcc make openssl-devel pkgconfig pam-devel tpm2-tss-devel expect shadow-utils curl ca-certificates python3 autoconf automake libtool json-c-devel libcurl-devel wget; \
    elif [ "$DISTRO" = centos9 ] || [ "$DISTRO" = centos10 ]; then \
      dnf --enablerepo=crb install -y gcc make pkgconf-pkg-config pam-devel tpm2-tss-devel swtpm expect shadow-utils ca-certificates python3 util-linux && \
      dnf clean all; \
    else \
      if [ "$DISTRO" = ubuntu20 ]; then \
        swtpm_package=; legacy_build_packages='autoconf automake libtool libjson-c-dev libcurl4-openssl-dev libssl-dev'; \
      else \
        swtpm_package=swtpm; legacy_build_packages=; \
      fi && \
      apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        build-essential pkg-config libpam0g-dev libtss2-dev $swtpm_package $legacy_build_packages expect passwd curl ca-certificates python3 util-linux; \
    fi
RUN if [ "$DISTRO" = centos7 ]; then \
      curl -fsSL https://www.openssl.org/source/old/1.1.1/openssl-1.1.1w.tar.gz -o /tmp/openssl.tar.gz && \
      mkdir /tmp/openssl && tar -xzf /tmp/openssl.tar.gz -C /tmp/openssl --strip-components=1 && \
      cd /tmp/openssl && ./config --prefix=/opt/openssl111 shared && make -j2 && make install_sw; \
    fi && \
    if [ "$DISTRO" = centos7 ] || [ "$DISTRO" = ubuntu20 ]; then \
      curl -fsSL https://github.com/tpm2-software/tpm2-tss/releases/download/3.2.3/tpm2-tss-3.2.3.tar.gz -o /tmp/tpm2-tss.tar.gz && \
      mkdir /tmp/tpm2-tss && tar -xzf /tmp/tpm2-tss.tar.gz -C /tmp/tpm2-tss --strip-components=1 && \
      cd /tmp/tpm2-tss && ./configure --prefix=/usr/local --disable-doxygen-doc --disable-fapi && make -j2 && make install && ldconfig; \
    fi
RUN curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --profile minimal
WORKDIR /work
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY tests/docker/in_container.sh /usr/local/bin/in_container.sh
COPY tests/docker/login_check.py /work/tests/docker/login_check.py
COPY tests/docker/recovery_check.c /work/tests/docker/recovery_check.c
RUN cargo build --release --locked
CMD ["/bin/sh", "/usr/local/bin/in_container.sh"]
