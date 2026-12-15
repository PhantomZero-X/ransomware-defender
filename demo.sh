#!/usr/bin/env bash
# Creates harmless fake "suspicious" files in a temp dir and runs defender
# against them. No real malware, nothing executable.
set -u
BIN="${1:-./target/release/defender}"
DIR="$(mktemp -d)"
echo "demo dir: $DIR"

printf 'MZ this is not a real program' > "$DIR/invoice.pdf.exe"
printf 'pretend encrypted content'    > "$DIR/family-photo.jpg.locked"
printf 'call us maybe'                 > "$DIR/HOW_TO_DECRYPT.txt"
printf 'buy milk, ship the thing'      > "$DIR/notes.txt"

echo "=== scan (expect HIGH findings, exit 2) ==="
"$BIN" scan "$DIR" --json "$DIR/report.json"
echo "scan exit code: $?"

echo
echo "=== canary (expect intact, then TAMPERED after we touch one) ==="
"$BIN" canary init "$DIR/docs"
"$BIN" canary check "$DIR/docs"
echo "tamper" >> "$DIR/docs/AAA_defender_canary.txt"
"$BIN" canary check "$DIR/docs"
echo "canary exit code: $?"

echo
echo "=== quarantine the fake exe ==="
"$BIN" quarantine "$DIR/invoice.pdf.exe" --vault "$DIR/vault"
ls -la "$DIR/vault"

echo
echo "=== YARA: built-in rules + a custom rule ==="
"$BIN" yara check
cat > "$DIR/custom.yar" <<'YAR'
rule DemoMarker
{
    meta:
        description = "demo marker rule"
        score = 42
    strings:
        $m = "DEFENDER_DEMO_MARKER"
    condition:
        $m
}
YAR
printf 'hello DEFENDER_DEMO_MARKER world' > "$DIR/marked.txt"
"$BIN" scan "$DIR/marked.txt" --yara "$DIR/custom.yar"
echo "yara scan exit code: $? (0 = below HIGH, the +42 still shows)"

echo
echo "=== real-time watch (expect instant ALERT on canary tamper, exit 2) ==="
"$BIN" canary init "$DIR/watched" >/dev/null
"$BIN" watch "$DIR/watched" --seconds 15 &
WATCH_PID=$!
sleep 1
echo "tamper" >> "$DIR/watched/AAA_defender_canary.txt"
wait $WATCH_PID
echo "watch exit code: $?"

echo
echo "=== network audit (whatever this machine is doing right now) ==="
"$BIN" network
echo "network exit code: $?"

echo
echo "demo files left in $DIR for inspection"
