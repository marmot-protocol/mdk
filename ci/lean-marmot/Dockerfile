FROM rust:1.100.1-trixie@sha256:8bece81029a52ffc1e021b36a8488a00df85aed23332054ac1040d83d6f23e16
RUN apt-get update && apt-get install -y --no-install-recommends clang-19=1:19.1.7-3+b1 python3 zstd \
    && ln -s /usr/bin/clang++-19 /usr/local/bin/clang++
WORKDIR /spec
ENV PATH="/opt/lean/bin:/opt/zig:${PATH}" ORACLE_DOWNLOADS=/downloads
RUN mkdir /opt/lean /opt/zig /downloads && \
    curl -fsSL --retry 3 https://github.com/leanprover/lean4/releases/download/v4.33.1/lean-4.33.1-linux.tar.zst -o lean.tar.zst && \
    echo '890afd185370f85666025b883914ab4f4b339136f8c96167b69cfb62aecaf235  lean.tar.zst' | sha256sum -c - && \
    tar --zstd -xf lean.tar.zst --strip-components=1 -C /opt/lean && rm lean.tar.zst && \
    curl -fsSL --retry 3 https://ziglang.org/download/0.17.1/zig-x86_64-linux-0.17.1.tar.xz -o zig.tar.xz && \
    echo '3581863e3cbcfd0fce0efc682ce7e9e93da96668a977791d356a26d2a7e9b17a  zig.tar.xz' | sha256sum -c - && \
    tar -xf zig.tar.xz --strip-components=1 -C /opt/zig && rm zig.tar.xz
COPY . .
RUN cargo fetch --locked --manifest-path oracle/Cargo.toml && \
    curl -fsSL --retry 3 https://codeload.github.com/leanprover/lean4/tar.gz/819816b2e0a3bf405af45ae5c7af2491d8f5bee6 -o /downloads/lean.tar.gz && \
    curl -fsSL --retry 3 https://codeload.github.com/microsoft/mimalloc/tar.gz/refs/tags/v2.2.3 -o /downloads/mi.tar.gz
ENV CARGO_NET_OFFLINE=true MDK=/candidate
ENTRYPOINT ["/spec/oracle-pkg/ci.sh"]
