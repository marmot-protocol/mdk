#!/usr/bin/env bash
# Update the version and SHA-256 together, then run from the repository root.
set -euo pipefail
version=17.0.0
sha256=d62e5bab70ca74f099343f71224fa051cb1fdd61a1ab45c0488c44cfc0b6102e
url="https://www.unicode.org/Public/$version/ucd/extracted/DerivedGeneralCategory.txt"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
curl -fsS "$url" -o "$work/categories"
echo "$sha256  $work/categories" | sha256sum -c - >&2

formats=()
letters=()
while read -r range delimiter category _; do
    [[ $delimiter == ";" ]] || continue
    case $category in Cf|Lo|Lm) ;; *) continue ;; esac
    start=$((16#${range%..*}))
    end=$((16#${range##*.}))
    if [[ $category == Cf ]]; then
        formats+=("$start 0x${range/../..=0x}")
    elif (( start <= 0x18AA && end >= 0x1820 )); then
        (( start >= 0x1820 && end <= 0x18AA )) || {
            echo "Review Mongolian letter boundary: $range" >&2
            exit 1
        }
        letters+=("$start 0x${range/../..=0x}")
    fi
done < "$work/categories"

emit() {
    local name=$1
    shift
    printf '\npub(super) fn %s(ch: char) -> bool {\n' "$name"
    printf '    matches!(\n        ch as u32,\n'
    printf '%s\n' "$@" | LC_ALL=C sort -n | cut -d" " -f2 | sed '1s/^/        /; 2,$s/^/            | /'
    printf '    )\n}\n'
}
{
    echo "// Unicode $version, see LICENSE-UNICODE."
    echo "// Regenerate with bash scripts/generate_terminal_unicode.sh"
    emit is_format "${formats[@]}"
    emit is_mongolian_letter "${letters[@]}"
} | rustfmt --edition 2024 > "$work/unicode.rs"
cp "$work/unicode.rs" crates/cli/src/terminal/unicode.rs
