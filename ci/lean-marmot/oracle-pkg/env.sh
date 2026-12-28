#!/usr/bin/env bash
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)
cd "$root"
out=$(realpath -m "${SPEC_WORK:?}")
umask 077
mkdir -p "$out"/{tmp,bin,downloads}
export XDG_CACHE_HOME="$out/cache" ZIG_LOCAL_CACHE_DIR="$out/zig-local" ZIG_GLOBAL_CACHE_DIR="$out/zig-global" PYTHONDONTWRITEBYTECODE=1
ulimit -c 0
