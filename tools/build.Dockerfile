# SPDX-License-Identifier: GPL-2.0-or-later
# Build from the repository root with -f tools/build.Dockerfile on x86-64.
FROM rust:1.101.0-bookworm@sha256:2c873f08f668851095c2df73442a1a3097ba696d5a3ad46b05b52b69cf6b2e19
RUN rustup toolchain install nightly-2026-12-31 --profile minimal --component rust-src
RUN cargo install -j 2 --locked cargo-zigbuild --version '=0.25.1'
# The wheel contains Zig and its libc sources. Keep them together.
RUN curl -fsSL https://files.pythonhosted.org/packages/9d/ef/494f128ea7ec3345850bbd75d2cb7b987006fb5601c37543e8fa83e5e3d4/ziglang-0.14.1-py3-none-manylinux_2_12_x86_64.manylinux2010_x86_64.musllinux_1_1_x86_64.whl -o /zig.zip \
    && echo '6eb9d4d759b292c83810dbee2e9e8e3fbfbf01d864e6e9811bae711fd74e1c2f  /zig.zip' | sha256sum -c - \
    && unzip -q /zig.zip 'ziglang/*' -d /opt && rm /zig.zip \
    && chmod +x /opt/ziglang/zig && ln -s /opt/ziglang/zig /usr/local/bin/zig && zig version
WORKDIR /src
CMD ["tools/build.sh"]
