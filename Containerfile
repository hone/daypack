FROM quay.io/fedora/fedora:44

ARG LIFECYCLE_VERSION=0.21.29

RUN dnf install -y --setopt=install_weak_deps=False \
      bash ca-certificates curl tar git gcc make pkgconf shadow-utils \
    && dnf clean all

RUN arch="$(uname -m)" \
    && case "$arch" in \
         x86_64)  lc_arch="x86-64" ;; \
         aarch64) lc_arch="arm64" ;; \
         *) echo "unsupported arch: $arch" >&2; exit 1 ;; \
       esac \
    && base_url="https://github.com/buildpacks/lifecycle/releases/download/v${LIFECYCLE_VERSION}" \
    && tgz="lifecycle-v${LIFECYCLE_VERSION}+linux.${lc_arch}.tgz" \
    && mkdir -p /cnb/lifecycle /cnb/buildpacks /layers /workspace /platform \
    && curl -fsSL "${base_url}/${tgz}" -o "/tmp/${tgz}" \
    && curl -fsSL "${base_url}/lifecycle-v${LIFECYCLE_VERSION}-checksums.txt" -o /tmp/lifecycle-checksums.txt \
    && expected="$(awk -v f="/${tgz}" 'substr($1, length($1) - length(f) + 1) == f { print $2; exit }' /tmp/lifecycle-checksums.txt)" \
    && test -n "${expected}" \
    && echo "${expected}  /tmp/${tgz}" | sha256sum -c - \
    && tar -xzf "/tmp/${tgz}" -C /cnb/lifecycle --strip-components=1 \
         lifecycle/lifecycle lifecycle/detector lifecycle/builder lifecycle/launcher \
    && chmod 0755 /cnb/lifecycle/lifecycle /cnb/lifecycle/launcher \
    && rm -f "/tmp/${tgz}" /tmp/lifecycle-checksums.txt

RUN useradd -m -u 1000 -U -s /bin/bash cnb \
    && chown -R cnb:cnb /layers /workspace /platform /home/cnb \
    && chmod 0775 /layers /workspace /platform /home/cnb

ENV CNB_USER_ID=1000 \
    CNB_GROUP_ID=1000

USER cnb
WORKDIR /workspace
