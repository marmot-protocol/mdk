# Shared shell helper for scripts that invoke Cargo on `marmot-c` directly.
# Prebuilds and snapshots the formatted generated Rust modules (reusing Cargo's
# main build directory with a private target directory) and exports
# `MARMOT_C_PREBUILT_GENERATED_DIR` so `marmot-c/build.rs` copies them straight
# into `OUT_DIR` instead of compiling a second workspace in `target/marmot-c-host/`.

export_marmot_c_host_tools() {
    local workspace_dir="$1"
    local work_dir="$2"
    if [[ -n "${MARMOT_C_PREBUILT_GENERATED_DIR:-}" ]]; then
        return 0
    fi
    local tools_json="$work_dir/generated-bindings.json"
    local rc=0
    python3 "$workspace_dir/scripts/check_c_binding_parity.py" --prepare-generated "$tools_json" || rc=$?
    if [[ "$rc" -eq 3 ]]; then
        echo "warning: main-target marmot-c host artifacts were unusable; falling back to isolated marmot-c-host build" >&2
        return 0
    elif [[ "$rc" -ne 0 ]]; then
        return "$rc"
    fi
    MARMOT_C_PREBUILT_GENERATED_DIR="$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["MARMOT_C_PREBUILT_GENERATED_DIR"])' "$tools_json")"
    export MARMOT_C_PREBUILT_GENERATED_DIR
}
