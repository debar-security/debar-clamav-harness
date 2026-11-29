#!/usr/bin/env bash
set -euo pipefail

rounds="${1:?usage: race-in-container.sh ROUNDS SCAN_SECONDS RESULTS_DIRECTORY}"
scan_seconds="${2:?usage: race-in-container.sh ROUNDS SCAN_SECONDS RESULTS_DIRECTORY}"
results="${3:?usage: race-in-container.sh ROUNDS SCAN_SECONDS RESULTS_DIRECTORY}"

work=/tmp/speed-race
corpus="$work/corpus"
empty="$work/empty"
databases="$work/databases"
reference_databases="$work/reference-databases"
debar_image="$work/debar.image"
scanner_output="$work/scanner-output"
most_copies=65536
kinds=(system text html binary pdf ole2 tar)
reference_options=(
    --disable-cache --bytecode=no --heuristic-alerts=no
    --scan-pe=no --scan-elf=no --scan-swf=no --scan-xmldocs=no --scan-hwp3=no --scan-onenote=no
    --scan-image=no --scan-image-fuzzy-hash=no --max-embeddedpe=1
    --max-filesize=2000M --max-scansize=4000M
)

prepare() {
    mkdir -p "$work" "$empty" "$databases" "$reference_databases"
    cp /var/lib/clamav/*.cvd /var/lib/clamav/*.sign "$databases/"
    cp "$databases"/* "$reference_databases/"
    cp /speed-race/parsers-debar-has.cfg "$reference_databases/"
    cp -R /corpus/. "$corpus"
    /debar/debar-compiler --databases "$databases" --image "$debar_image" \
        --account "$work/debar-account.json" > /dev/null
    find "$debar_image" "$corpus" "$reference_databases" -type f -exec cat {} + > /dev/null
}

describe() {
    echo "architecture: $(uname -m)"
    echo "processors: $(nproc)"
    echo "loadavg at start: $(cat /proc/loadavg)"
    echo "reference: $(clamscan --version)"
    echo "reference options: ${reference_options[*]}"
    echo "reference switch file: $(tr '\n' ' ' < /speed-race/parsers-debar-has.cfg)"
    for kind in "${kinds[@]}"; do
        echo "kind $kind: $(files_in "$corpus/$kind") files, $(bytes_in "$corpus/$kind") bytes"
    done
}

files_in() { find "$1" -type f | wc -l; }

bytes_in() { find "$1" -type f -printf '%s\n' | awk '{ total += $1 } END { print total + 0 }'; }

seconds_between() { awk -v started="$1" -v finished="$2" 'BEGIN { printf "%.6f", finished - started }'; }

copies_of() {
    targets=()
    local copy
    for ((copy = 0; copy < $2; copy++)); do
        targets+=("$1")
    done
}

reference_wall_seconds() {
    local folder="$1" copies="$2" started finished status=0 scanned expected
    copies_of "$folder" "$copies"
    started="$EPOCHREALTIME"
    clamscan "${reference_options[@]}" -r -d "$reference_databases" "${targets[@]}" \
        > "$scanner_output" 2>&1 || status=$?
    finished="$EPOCHREALTIME"
    scanned="$(awk -F': ' '/^Scanned files:/ { print $2 }' "$scanner_output")"
    expected=$(($(files_in "$folder") * copies))
    if [ "$status" -gt 1 ] || [ "$scanned" != "$expected" ]; then
        echo "the reference scanned ${scanned:-no} files of $expected in $folder, exit $status:" >&2
        tail -n 40 "$scanner_output" >&2
        exit 1
    fi
    seconds_between "$started" "$finished"
}

debar_wall_seconds() {
    local folder="$1" copies="$2" started finished scanned expected
    copies_of "$folder" "$copies"
    started="$EPOCHREALTIME"
    if ! /debar/debar measure-scan --image "$debar_image" "${targets[@]}" > "$scanner_output" 2>&1; then
        echo "Debar could not scan $folder:" >&2
        tail -n 40 "$scanner_output" >&2
        exit 1
    fi
    finished="$EPOCHREALTIME"
    scanned="$(grep -o '"files":[0-9]*' "$scanner_output" | cut -d: -f2)"
    expected=$(($(files_in "$folder") * copies))
    if [ "$scanned" != "$expected" ]; then
        echo "Debar scanned ${scanned:-no} files of $expected in $folder" >&2
        exit 1
    fi
    seconds_between "$started" "$finished"
}

copies_to_fill_scan_seconds() {
    local scanner="$1" folder="$2" copies=1 load scanning
    load="$("${scanner}_wall_seconds" "$empty" 1)"
    while :; do
        scanning="$(awk -v total="$("${scanner}_wall_seconds" "$folder" "$copies")" -v load="$load" \
            'BEGIN { printf "%.6f", total - load }')"
        if awk -v spent="$scanning" -v target="$scan_seconds" -v copies="$copies" -v most="$most_copies" \
            'BEGIN { exit !(spent >= target / 4 || copies * 4 > most) }'; then
            break
        fi
        copies=$((copies * 4))
    done
    awk -v spent="$scanning" -v target="$scan_seconds" -v copies="$copies" -v most="$most_copies" \
        'BEGIN { wanted = spent > 0 ? int(copies * target / spent + 0.999) : most; if (wanted < 1) wanted = 1; if (wanted > most) wanted = most; print wanted }'
}

time_load() {
    local round="$1" scanner="$2" load
    load="$("${scanner}_wall_seconds" "$empty" 1)"
    printf '%s\t%s\t%s\n' "$round" "$scanner" "$load" >> "$results/loads.tsv"
    echo "round $round $scanner load: $load s" >&2
}

time_kind() {
    local round="$1" kind="$2" scanner="$3" copies="$4" total
    total="$("${scanner}_wall_seconds" "$corpus/$kind" "$copies")"
    printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$round" "$kind" "$scanner" "$copies" \
        "$(bytes_in "$corpus/$kind")" "$total" >> "$results/rounds.tsv"
    echo "round $round $kind $scanner: $copies copies, $total s" >&2
}

prepare
describe > "$results/machine.txt"
cat "$results/machine.txt" >&2
declare -A reference_copies debar_copies
for kind in "${kinds[@]}"; do
    reference_copies[$kind]="$(copies_to_fill_scan_seconds reference "$corpus/$kind")"
    debar_copies[$kind]="$(copies_to_fill_scan_seconds debar "$corpus/$kind")"
    echo "$kind: the reference scans ${reference_copies[$kind]} copies, Debar ${debar_copies[$kind]}" >&2
done
printf 'round\tscanner\tload_seconds\n' > "$results/loads.tsv"
printf 'round\tkind\tscanner\tcopies\tbytes_per_copy\ttotal_seconds\n' > "$results/rounds.tsv"
for ((round = 1; round <= rounds; round++)); do
    time_load "$round" reference
    time_load "$round" debar
    for kind in "${kinds[@]}"; do
        if ((round % 2)); then
            time_kind "$round" "$kind" reference "${reference_copies[$kind]}"
            time_kind "$round" "$kind" debar "${debar_copies[$kind]}"
        else
            time_kind "$round" "$kind" debar "${debar_copies[$kind]}"
            time_kind "$round" "$kind" reference "${reference_copies[$kind]}"
        fi
    done
done
echo "loadavg at end: $(cat /proc/loadavg)" >> "$results/machine.txt"
