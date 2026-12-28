#!/usr/bin/env bash
set -euo pipefail
source "$(dirname "$0")/env.sh"
export TMPDIR="$out/tmp"
set -x
test "$(uname -sm)" = "Linux x86_64"
rev=819816b2e0a3bf405af45ae5c7af2491d8f5bee6
lean --version | grep -F "$rev"
test "$(zig version)" = 0.17.1
prefix=$(lean --print-prefix)
d=$(mktemp -d "$out/tmp/build.XXXXXXXX")
trap 'rm -rf "$d"' EXIT
cd "$out/downloads"
fetch() {
    if [[ ! -s $1 ]]; then
        curl -fsSL --retry 3 "$2" -o "$d/$1"
        mv "$d/$1" "$1"
    fi
}
fetch lean.tar.gz "https://codeload.github.com/leanprover/lean4/tar.gz/$rev"
fetch mi.tar.gz https://codeload.github.com/microsoft/mimalloc/tar.gz/refs/tags/v2.2.3
sha256sum -c <<'HASH'
ac5ba94172b60823215a22b87ae923c5b05ef0cdd9047df2a832c16da02a6447  mi.tar.gz
47c32e1161cd946b127fe5c7b4a1d40a16df1a09f142fd7828f37028ec14b347  lean.tar.gz
HASH
mkdir "$d/lean-src" "$d/obj"
tar -xzf lean.tar.gz --strip-components=1 -C "$d/lean-src" --wildcards '*/src/runtime/*' '*/src/include/*' '*/src/util/*.h' '*/src/kernel/*.h'
tar -xzf mi.tar.gz -C "$d"
cd "$d"
patch -p1 --fuzz=0 <"$root/oracle-pkg/runtime.patch"
sha256sum -c <<'HASH'
da85f4587acd8b634a12b1ec83e7e148947c59faae203226f63dd031e24c3531  lean-src/src/runtime/init_module.cpp
82cc28630e7d1f0b6623d11bf30fd5eac4cc2309f1b750a8368bf8840a327f3d  lean-src/src/runtime/io.cpp
236e2b17ebbbcbd2312c18cc748a880fd580d124a3c1b8100c7275ab59ca960e  mimalloc-2.2.3/src/prim/unix/prim.c
HASH
echo "#define LEAN_GITHASH \"$rev\"" > githash.h
cmp "$prefix/include/lean/mimalloc.h" mimalloc-2.2.3/include/mimalloc.h
export SOURCE_DATE_EPOCH=0
flags=(-ffunction-sections -fdata-sections -fstack-clash-protection -fPIC -ffp-contract=off -DNDEBUG -I"$prefix/include" -ffile-prefix-map="$d"=/build -ffile-prefix-map="$root"=/source)
zig cc "${flags[@]}" -Os -Wno-date-time -DMI_DEFAULT_ARENA_RESERVE=0 -Imimalloc-2.2.3/include -c mimalloc-2.2.3/src/static.c -o obj/mi.o
for f in init_module io platform stackinfo interrupt alloc apply byteslice debug exception hash mpn mpz object object_ref thread utf8; do
    clang++ -std=c++20 -DLEAN_DEFAULT_THREAD_STACK_SIZE=8388608 "${flags[@]}" -Os -I. -Ilean-src/src -c "lean-src/src/runtime/$f.cpp" -o "obj/$f.o"
done
ar rcsD libleanrt.a obj/*.o
cd "$root"
mkdir -p "$d/lean"/{MarmotCore,Next}
export LEAN_PATH="$d/lean"
objs=()
for m in MarmotCore/{Convergence,Trace,Codec,Wire} Next/{Cursor,Fast,Direct}; do
    base=lean; if [[ $m == Next/* ]]; then base=wave2/lean; fi
    lean -DwarningAsError=true -R "$base" -o "$d/lean/$m.olean" -c "$d/lean/$m.c" "$base/$m.lean"
    zig cc -O2 "${flags[@]}" -c "$d/lean/$m.c" -o "$d/lean/$m.o"
    objs+=("$d/lean/$m.o")
done
lean -DwarningAsError=true -R oracle-pkg -o "$d/lean/Oracle.olean" oracle-pkg/Oracle.lean |tee "$d/proof"
python3 - "$d/proof" <<'PY'
import re,sys
text=open(sys.argv[1]).read()
for name in ['Spec.winner','Spec.effects','Next.Direct.step']:
    m=re.search("'"+re.escape(name)+r"' (?:does not depend on any axioms|depends on axioms: \[([^\]]*)\])",text)
    if not m or set((m[1] or '').replace(',',' ').split())-{'propext','Quot.sound','Classical.choice'}:
        raise ValueError(name)
PY
zig cc -O2 "${flags[@]}" -DMARMOT_INITIALIZER=initialize_Next_Direct -Dmarmot_lean_step=next_direct_step -c zig/lean_shim.c -o "$d/shim.o"
zig build-obj zig/shell.zig -O ReleaseFast -lc -fstrip -ffunction-sections -fdata-sections -fPIC -fno-compiler-rt -femit-bin="$d/shell.o"
clang++ -Os "${flags[@]}" -c zig/guard.cpp -o "$d/guard.o"
ld -r --gc-sections --force-group-allocation -u marmot_init -u marmot_step -u marmot_free -o "$d/bundle.o" --start-group "$d"/{shell,guard,shim}.o "${objs[@]}" "$d/libleanrt.a" "$prefix/lib/lean"/{libInit,libStd}.a --end-group
objcopy -G marmot_init -G marmot_step -G marmot_free "$d/bundle.o" "$d/marmot.o"
ar rcsD "$d/libmarmot.a" "$d/marmot.o"
cc -O2 -Wall -Wextra -Werror -Iwave2/include oracle-pkg/main.c "$d/libmarmot.a" -Wl,--gc-sections -lstdc++ -lm -pthread -o "$d/spec"
nm -a "$d/spec" > "$d/names"
if grep -Ei '(__gmp|\b[UutT] _?uv_|[Ll]ibuv|pthread_create|sigaltstack|prctl)' "$d/names"; then exit 1; fi
strip -s "$d/spec"
"$d/spec" --version
readelf -d "$d/spec" |grep NEEDED
install -m 755 "$d/spec" "$out/bin/marmot-spec-oracle"
install -m 644 "$d/libmarmot.a" "$out/bin/libmarmot.a"
install -m 644 "$d/libleanrt.a" "$out/bin/libleanrt.a"
sha256sum "$out/bin/marmot-spec-oracle"
stat -c '%s %n' "$out/bin/marmot-spec-oracle"
