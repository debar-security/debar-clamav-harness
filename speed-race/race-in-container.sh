#!/usr/bin/env bash
set -Eeuo pipefail
shopt -s inherit_errexit
trap 'echo "$0: line $LINENO: $BASH_COMMAND failed" >&2' ERR

rounds="${1:?usage: race-in-container.sh ROUNDS SCAN_SECONDS RESULTS_DIRECTORY}"
scan_seconds="${2:?usage: race-in-container.sh ROUNDS SCAN_SECONDS RESULTS_DIRECTORY}"
results="${3:?usage: race-in-container.sh ROUNDS SCAN_SECONDS RESULTS_DIRECTORY}"

work=/tmp/speed-race
corpus="$work/corpus"
positive_control="$work/positive-control"
empty="$work/empty"
databases="$work/databases"
reference_databases="$work/reference-databases"
reference_temporary_files=/tmp/reference-temporary-files
debar_image="$work/debar.image"
scanner_output="$work/scanner-output"
debar_reports="$work/debar-reports"
switch_file=/speed-race/parsers-debar-has.cfg
most_copies=65536
mapfile -t kinds < <(cut -f1 /speed-race/kinds.tsv)
same_limits_as_debar=(
    --max-filesize=100M --max-scansize=400M --max-files=10000 --max-recursion=17 --max-scantime=120000
)
reference_options=(
    --disable-cache --bytecode=no --heuristic-alerts=no
    --scan-pe=no --scan-elf=no --scan-swf=no --scan-xmldocs=no --scan-hwp3=no --scan-onenote=no
    --scan-image=no --scan-image-fuzzy-hash=no --max-embeddedpe=1
    "${same_limits_as_debar[@]}"
    --tempdir="$reference_temporary_files"
)

prepare() {
    mkdir -p "$work" "$empty" "$databases" "$reference_databases" "$reference_temporary_files" "$debar_reports"
    cp /var/lib/clamav/*.cvd /var/lib/clamav/*.sign "$databases/"
    cp "$databases"/* "$reference_databases/"
    cp "$switch_file" "$reference_databases/"
    cp -R /corpus/. "$corpus"
    cp -R /positive-control/. "$positive_control"
    /debar/debar-compiler --databases "$databases" --image "$debar_image" \
        --account "$work/debar-account.json" > /dev/null
    find "$debar_image" "$corpus" "$positive_control" "$reference_databases" -type f -exec cat {} + > /dev/null
}

describe() {
    echo "architecture: $(uname -m)"
    echo "processor: $(lscpu | awk -F': *' '/^(Vendor ID|Model name)/ { printf "%s ", $2 }')"
    echo "processors: $(nproc)"
    echo "kernel: $(uname -r)"
    echo "loadavg at start: $(cat /proc/loadavg)"
    echo "reference: $(clamscan --version)"
    echo "reference options: ${reference_options[*]}"
    echo "reference switch file: $(tr '\n' ' ' < "$switch_file")"
    echo "reference options and switch file sha256: $({ printf '%s\n' "${reference_options[@]}"; cat "$switch_file"; } | sha256sum | cut -d' ' -f1)"
    echo "reference temporary files filesystem: $(findmnt -n -o FSTYPE -T "$reference_temporary_files")"
    echo "work directory filesystem: $(findmnt -n -o FSTYPE -T "$work")"
    echo "Debar binary sha256: $(sha256sum /debar/debar | cut -d' ' -f1)"
    echo "Debar compiled image sha256: $(sha256sum "$debar_image" | cut -d' ' -f1)"
    echo "Debar limits: its measure-scan defaults, which the reference is given as ${same_limits_as_debar[*]}"
    echo "argument bytes allowed: $(getconf ARG_MAX)"
    for kind in "${kinds[@]}"; do
        echo "kind $kind: $(files_in "$corpus/$kind") files, $(bytes_in "$corpus/$kind") bytes"
    done
    echo "positive control: $(files_in "$positive_control") files, $(bytes_in "$positive_control") bytes"
}

files_in() { find "$1" -type f | wc -l; }

bytes_in() { find "$1" -type f -printf '%s\n' | awk '{ total += $1 } END { print total + 0 }'; }

seconds_between() { awk -v started="$1" -v finished="$2" 'BEGIN { printf "%.6f", finished - started }'; }

reference_detections() {
    clamscan "${reference_options[@]}" --allmatch -r -d "$reference_databases" "$@" \
        > "$scanner_output" 2>&1 || {
        local status=$?
        if [ "$status" -gt 1 ]; then
            echo "the reference could not scan $*, exit $status:" >&2
            tail -n 40 "$scanner_output" >&2
            exit 1
        fi
    }
    sed -n 's/^\(.*\): \(.*\) FOUND$/\1\t\2/p' "$scanner_output" | sort -u
}

debar_detections() {
    local file report
    find "$@" -type f | sort | while read -r file; do
        report="$debar_reports/report.jsonl"
        if ! /debar/debar comparison-report --image "$debar_image" --every-match "$file" "$report" \
            > "$scanner_output" 2>&1; then
            echo "Debar could not scan $file:" >&2
            tail -n 40 "$scanner_output" >&2
            exit 1
        fi
        grep -o '"detections":\[[^]]*\]' "$report" | sed 's/^"detections":\[//; s/\]$//' |
            tr ',' '\n' | sed -n 's/^"\(.*\)"$/\1/p' | sed "s|^|$file\t|"
    done | sort -u
}

check_same_detections() {
    local folders=("${kinds[@]/#/$corpus/}" "$positive_control")
    reference_detections "${folders[@]}" > "$work/reference-detections.tsv"
    debar_detections "${folders[@]}" > "$work/debar-detections.tsv"
    find "${folders[@]}" -type f | sort | while read -r file; do
        printf '%s\t%s\t%s\n' "$file" \
            "$(awk -F'\t' -v file="$file" '$1 == file { print $2 }' "$work/reference-detections.tsv" | paste -sd, -)" \
            "$(awk -F'\t' -v file="$file" '$1 == file { print $2 }' "$work/debar-detections.tsv" | paste -sd, -)"
    done > "$results/detections.tsv"
    local files differing controls controls_detected
    files="$(wc -l < "$results/detections.tsv")"
    differing="$(awk -F'\t' '$2 != $3' "$results/detections.tsv" | wc -l)"
    controls="$(files_in "$positive_control")"
    controls_detected="$(awk -F'\t' -v control="$positive_control/" \
        'index($1, control) == 1 && $2 != "" { n++ } END { print n + 0 }' "$results/detections.tsv")"
    printf '%s files scanned with every match on both sides, %s with different detections; %s of %s positive-control files detected by both, %s detection names in all.\n' \
        "$files" "$differing" "$controls_detected" "$controls" \
        "$(cut -f2 "$results/detections.tsv" | tr ',' '\n' | grep -c . || true)" > "$results/detections.txt"
    cat "$results/detections.txt" >&2
    if [ "$differing" -ne 0 ]; then
        echo "the scanners report different detections; file, the reference's, Debar's:" >&2
        awk -F'\t' '$2 != $3' "$results/detections.tsv" >&2
        exit 1
    fi
    if [ "$controls_detected" -eq 0 ]; then
        echo "no positive-control file was detected, so the detection check proves nothing" >&2
        exit 1
    fi
    for folder in "${folders[@]}"; do
        detected_files[$(basename "$folder")]="$(awk -F'\t' -v folder="$folder/" \
            'index($1, folder) == 1 && $2 != "" { n++ } END { print n + 0 }' "$results/detections.tsv")"
    done
    detected_files[empty]=0
    reference_wall_seconds "$positive_control" 1 > /dev/null
    debar_wall_seconds "$positive_control" 1 > /dev/null
    printf 'Scanned as the race times them, stopping at the first detection, both scanners found the same %s positive-control files detected.\n' \
        "${detected_files[positive-control]}" >> "$results/detections.txt"
}

most_copies_of() {
    local folder="$1" argument_bytes
    argument_bytes=$(($(getconf ARG_MAX) / 2))
    awk -v allowed="$argument_bytes" -v path_bytes="${#folder}" -v most="$most_copies" \
        'BEGIN { fit = int(allowed / (path_bytes + 1)); print fit < most ? fit : most }'
}

copies_of() {
    targets=()
    local copy
    for ((copy = 0; copy < $2; copy++)); do
        targets+=("$1")
    done
}

expected_detected_files() {
    local folder="$1" copies="$2"
    echo $((${detected_files[$(basename "$folder")]} * copies))
}

reference_wall_seconds() {
    local folder="$1" copies="$2" started finished status=0 scanned infected expected_infected expected
    copies_of "$folder" "$copies"
    started="$EPOCHREALTIME"
    clamscan "${reference_options[@]}" -r -d "$reference_databases" "${targets[@]}" \
        > "$scanner_output" 2>&1 || status=$?
    finished="$EPOCHREALTIME"
    scanned="$(awk -F': ' '/^Scanned files:/ { print $2 }' "$scanner_output")"
    infected="$(awk -F': ' '/^Infected files:/ { print $2 }' "$scanner_output")"
    expected=$(($(files_in "$folder") * copies))
    expected_infected="$(expected_detected_files "$folder" "$copies")"
    if [ "$status" -gt 1 ] || [ "$scanned" != "$expected" ] || [ "$infected" != "$expected_infected" ]; then
        echo "the reference scanned ${scanned:-no} files of $expected in $folder and found ${infected:-no} infected of $expected_infected, exit $status:" >&2
        tail -n 40 "$scanner_output" >&2
        exit 1
    fi
    seconds_between "$started" "$finished"
}

debar_wall_seconds() {
    local folder="$1" copies="$2" started finished scanned detected cut expected expected_detected
    copies_of "$folder" "$copies"
    started="$EPOCHREALTIME"
    if ! /debar/debar measure-scan --image "$debar_image" "${targets[@]}" > "$scanner_output" 2>&1; then
        echo "Debar could not scan $folder:" >&2
        tail -n 40 "$scanner_output" >&2
        exit 1
    fi
    finished="$EPOCHREALTIME"
    scanned="$(grep -o '"files":[0-9]*' "$scanner_output" | cut -d: -f2)"
    cut="$(grep -o '"cut_by_the_scan_time_limit":[0-9]*' "$scanner_output" | cut -d: -f2)"
    detected="$({ grep -oE '"verdict":"(strong_indicator|potentially_unwanted)"' "$scanner_output" || true; } | wc -l)"
    expected=$(($(files_in "$folder") * copies))
    expected_detected="$(expected_detected_files "$folder" "$copies")"
    if [ "$scanned" != "$expected" ] || [ "$cut" != 0 ] || [ "$detected" != "$expected_detected" ]; then
        echo "Debar scanned ${scanned:-no} files of $expected in $folder, ${cut:-unknown} cut by the scan time limit, $detected detected of $expected_detected" >&2
        exit 1
    fi
    seconds_between "$started" "$finished"
}

copies_to_fill_scan_seconds() {
    local scanner="$1" folder="$2" copies=1 load total scanning most
    most="$(most_copies_of "$folder")"
    load="$("${scanner}_wall_seconds" "$empty" 1)"
    while :; do
        total="$("${scanner}_wall_seconds" "$folder" "$copies")"
        scanning="$(awk -v total="$total" -v load="$load" 'BEGIN { printf "%.6f", total - load }')"
        if awk -v spent="$scanning" -v target="$scan_seconds" -v copies="$copies" -v most="$most" \
            'BEGIN { exit !(spent >= target / 4 || copies * 4 > most) }'; then
            break
        fi
        copies=$((copies * 4))
    done
    awk -v spent="$scanning" -v target="$scan_seconds" -v copies="$copies" -v most="$most" \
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
{ cat "$results/run.txt"; describe; } > "$results/machine.txt"
cat "$results/machine.txt" >&2
declare -A detected_files reference_copies debar_copies
check_same_detections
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
