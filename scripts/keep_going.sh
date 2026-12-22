# Source this in a Just recipe, then start each stage with `run`. A failed
# stage does not stop the ones after it: the recipe fails at the end and names
# every stage that failed, so one lane run reports all its failures.
set -uo pipefail
failed_stages=()

run() {
    "$@" || failed_stages+=("$*")
}

report_failed_stages() {
    local status=$?
    if ((${#failed_stages[@]} == 0)); then
        exit "$status"
    fi
    echo "error: ${#failed_stages[@]} stage(s) failed:" >&2
    printf '  %s\n' "${failed_stages[@]}" >&2
    exit 1
}
trap report_failed_stages EXIT
