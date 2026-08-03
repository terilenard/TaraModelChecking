#!/bin/bash
#
# Extended Network-Exposure experiments for PRISM TARA-EPSS model.
# Implements three additional studies on top of run_experiments_epss.sh:
#   1. Multi-horizon family of curves   (EPSS-network sweep × 6 horizons)
#   2. Defence-posture overlay          (EPSS-network sweep × 4 postures)
#   3. Real-world CVE benchmarks        (named CVE EPSS profiles × horizons)
#
# All experiments share tara_horizon.props (returns:
#   Pmax_compromised_bounded, Rmin_security_cost, Rmin_mitigation_cost).
# Only the first column is used by the new plots; the others are kept
# for compatibility with the existing CSV loader.

# Resolve paths relative to this script, so it can be run from any directory.
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# PRISM executable. Override with:  PRISM=/path/to/prism ./run_experiments_epss_ext.sh
# Defaults to whatever "prism" is on PATH.
PRISM="${PRISM:-prism}"

if ! command -v "$PRISM" >/dev/null 2>&1 && [ ! -x "$PRISM" ]; then
    echo "Error: PRISM not found (tried '$PRISM')." >&2
    echo "Install PRISM 4.10+ and either add it to PATH or run:" >&2
    echo "    PRISM=/path/to/prism/bin/prism $0" >&2
    exit 1
fi

MODEL_FILE="$SCRIPT_DIR/tara_epss.prism"
HORIZON_PROPS="$SCRIPT_DIR/tara_horizon.props"
OUTPUT_DIR="${OUTPUT_DIR:-$SCRIPT_DIR/experiment_results_epss}"

TMPFILE="$(mktemp -t prism_tara_epss_ext.XXXXXX)"
trap 'rm -f "$TMPFILE"' EXIT

STEP_HOURS=24.0

# Baseline defence parameters (used unless overridden by a posture)
DEFAULT_SEC=0.6
DEFAULT_DET=0.75
DEFAULT_MIT=0.75

# Baseline EPSS background values (used for non-swept dimensions)
DEFAULT_NET=0.05
DEFAULT_APP=0.03
DEFAULT_OS=0.02

mkdir -p "$OUTPUT_DIR"

HEADER3="Pmax_compromised_bounded,Rmin_security_cost,Rmin_mitigation_cost"

run_prism_horizon() {
    local csv="$1"; shift
    local prefix="$1"; shift
    echo -n "$prefix," >> "$csv"
    "$PRISM" "$MODEL_FILE" "$HORIZON_PROPS" "$@" \
        -const step_hours=$STEP_HOURS \
        -exportresults "$TMPFILE" 2>/dev/null
    awk '/^Result$/{getline; print $1}' "$TMPFILE" \
        | tr '\n' ',' | sed 's/,$//' >> "$csv"
    echo "" >> "$csv"
}

echo "Starting PRISM TARA-EPSS *extended* experiments..."
echo "==================================================="

# ============================================================
# 1. Multi-horizon family of curves
#    EPSS-network sweep at multiple time horizons.
#    Horizons (days, == steps since STEP_HOURS=24): 7, 14, 30, 60, 100, 200.
# ============================================================

echo ""
echo "[1/3] Multi-horizon family of curves (EPSS-network × {7,14,30,60,100,200} days)"
CSV="$OUTPUT_DIR/ext_multi_horizon.csv"
echo "epss_network,T_days,$HEADER3" > "$CSV"

for v in $(seq 0.01 0.05 0.96); do
    for t in 7 14 30 60 100 200; do
        run_prism_horizon "$CSV" "$v,$t" \
            -const epss_network=$v -const epss_app=$DEFAULT_APP -const epss_os=$DEFAULT_OS \
            -const sec_measures_eff=$DEFAULT_SEC -const detect_eff=$DEFAULT_DET \
            -const mitigation_success=$DEFAULT_MIT \
            -const T=$t
    done
done
echo "   Saved: $CSV"

# ============================================================
# 2. Defence-posture overlay
#    Four defence configurations sweep against EPSS-network, T=100 days.
#      weak           : sec=0.30, det=0.40, mit=0.40   (under-invested)
#      baseline       : sec=0.60, det=0.75, mit=0.75   (default)
#      strong         : sec=0.85, det=0.90, mit=0.90   (mature SOC)
#      detect_focus   : sec=0.30, det=0.90, mit=0.40   (detection-heavy only)
# ============================================================

echo ""
echo "[2/3] Defence-posture overlay (EPSS-network × {weak,baseline,strong,detect_focus})"

declare -A POSTURES=(
    ["weak"]="0.30,0.40,0.40"
    ["baseline"]="0.60,0.75,0.75"
    ["strong"]="0.85,0.90,0.90"
    ["detect_focus"]="0.30,0.90,0.40"
)

for posture in weak baseline strong detect_focus; do
    IFS=',' read -r sec det mit <<< "${POSTURES[$posture]}"
    CSV="$OUTPUT_DIR/ext_defence_${posture}.csv"
    echo "epss_network,$HEADER3" > "$CSV"
    for v in $(seq 0.01 0.05 0.96); do
        run_prism_horizon "$CSV" "$v" \
            -const epss_network=$v -const epss_app=$DEFAULT_APP -const epss_os=$DEFAULT_OS \
            -const sec_measures_eff=$sec -const detect_eff=$det \
            -const mitigation_success=$mit \
            -const T=100
    done
    echo "   Saved: $CSV"
done

# ============================================================
# 3. Real-world CVE benchmarks
#    Illustrative EPSS profiles for well-known CVEs (values approximate
#    disclosure-period EPSS scores; intended for qualitative comparison).
#      Log4Shell      (CVE-2021-44228) — app-side RCE in Java logging
#      EternalBlue    (CVE-2017-0144)  — SMB worm at OS/network level
#      Heartbleed     (CVE-2014-0160)  — OpenSSL memory disclosure
#      PrintNightmare (CVE-2021-34527) — Windows Print Spooler privilege esc.
#      LowBaseline    — non-critical background vulnerability
#    Horizons: 7, 14, 30, 60, 100, 200 days.
# ============================================================

echo ""
echo "[3/3] Real-world CVE benchmarks (5 CVEs × {7,14,30,60,100,200} days)"
CSV="$OUTPUT_DIR/ext_cve_benchmarks.csv"
echo "cve_name,epss_network,epss_app,epss_os,T_days,$HEADER3" > "$CSV"

declare -A CVES=(
    ["Log4Shell"]="0.94,0.97,0.10"
    ["EternalBlue"]="0.97,0.50,0.97"
    ["Heartbleed"]="0.97,0.04,0.02"
    ["PrintNightmare"]="0.20,0.30,0.97"
    ["LowBaseline"]="0.02,0.02,0.02"
)

for cve in Log4Shell EternalBlue Heartbleed PrintNightmare LowBaseline; do
    IFS=',' read -r net app os <<< "${CVES[$cve]}"
    for t in 7 14 30 60 100 200; do
        run_prism_horizon "$CSV" "$cve,$net,$app,$os,$t" \
            -const epss_network=$net -const epss_app=$app -const epss_os=$os \
            -const sec_measures_eff=$DEFAULT_SEC -const detect_eff=$DEFAULT_DET \
            -const mitigation_success=$DEFAULT_MIT \
            -const T=$t
    done
done
echo "   Saved: $CSV"

echo ""
echo "==================================================="
echo "Extended EPSS experiments completed."
ls -lh "$OUTPUT_DIR/"ext_*.csv
