#!/bin/bash

# Script to run PRISM experiments on the TARA EPSS model
# Uses EPSS (Exploit Prediction Scoring System) scores as the exploitation
# likelihood input. EPSS scores represent P(exploitation within 30 days) and are
# used directly as per-step values; see the paper's limitations section.
#
# Includes per-EPSS-type parameter ranges, fine-grained defence parameter
# studies, and reward-evolution experiments over a time horizon.

# Note: strict mode (set -e / pipefail) is deliberately NOT used. PRISM can fail
# to converge on individual parameter points (e.g. epss_network=0.01 for the
# unbounded expected-time property); the original runs recorded those cells as
# empty and carried on. Aborting the sweep instead would change the results.

# Resolve paths relative to this script, so it can be run from any directory.
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# PRISM executable. Override with:  PRISM=/path/to/prism ./run_experiments_epss.sh
# Defaults to whatever "prism" is on PATH.
PRISM="${PRISM:-prism}"

if ! command -v "$PRISM" >/dev/null 2>&1 && [ ! -x "$PRISM" ]; then
    echo "Error: PRISM not found (tried '$PRISM')." >&2
    echo "Install PRISM 4.10+ and either add it to PATH or run:" >&2
    echo "    PRISM=/path/to/prism/bin/prism $0" >&2
    exit 1
fi

MODEL_FILE="$SCRIPT_DIR/tara_epss.prism"
PROPS_FILE="$SCRIPT_DIR/tara.props"
HORIZON_PROPS="$SCRIPT_DIR/tara_horizon.props"
OUTPUT_DIR="${OUTPUT_DIR:-$SCRIPT_DIR/experiment_results_epss}"

TMPFILE="$(mktemp -t prism_tara_epss.XXXXXX)"
trap 'rm -f "$TMPFILE"' EXIT

# Time calibration: hours per model step (one operational monitoring cycle)
# 24.0 = daily  |  168.0 = weekly  |  1.0 = hourly
STEP_HOURS=24.0

# Default defence parameter values used when that parameter is not being swept
DEFAULT_SEC=0.6
DEFAULT_DET=0.75
DEFAULT_MIT=0.75

mkdir -p "$OUTPUT_DIR"

# Helper: run PRISM and append a CSV row
# Usage: run_prism <csv_file> <prefix_fields> <const_args...>
run_prism() {
    local csv="$1"; shift
    local prefix="$1"; shift
    echo -n "$prefix," >> "$csv"
    "$PRISM" "$MODEL_FILE" "$PROPS_FILE" "$@" \
        -const step_hours=$STEP_HOURS \
        -exportresults "$TMPFILE" 2>/dev/null
    awk '/^Result$/{getline; print $1}' "$TMPFILE" \
        | tr '\n' ',' | sed 's/,$//' >> "$csv"
    echo "" >> "$csv"
}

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

HEADER6="Pmax_compromised_20d,Rmax_time_compromised,Pmin_compromised_100d,Rmin_security_cost,Rmax_security_cost,Rmax_dwell_time"
HEADER3="Pmax_compromised_bounded,Rmin_security_cost,Rmin_mitigation_cost"

# Default baseline EPSS values for non-varied parameters:
#   Low-risk background: network=0.05, app=0.03, os=0.02
#   (EPSS ~5% represents a realistic but non-critical vulnerability)
DEFAULT_NET=0.05
DEFAULT_APP=0.03
DEFAULT_OS=0.02

echo "Starting PRISM TARA-EPSS experiments..."
echo "==========================================="

# ===========================================================
# 1. Per-EPSS-type sweeps (step 0.05, range 0.01-0.95)
#    Baseline for non-varied parameters: low-risk defaults above
# ===========================================================

echo ""
echo "[1/7] EPSS network sweep (epss_network: 0.01-0.95, step 0.05)"
CSV="$OUTPUT_DIR/epss_network_experiment.csv"
echo "epss_network,$HEADER6" > "$CSV"
for v in $(seq 0.01 0.05 0.96); do
    run_prism "$CSV" "$v" \
        -const epss_network=$v -const epss_app=$DEFAULT_APP -const epss_os=$DEFAULT_OS \
        -const sec_measures_eff=$DEFAULT_SEC -const detect_eff=$DEFAULT_DET \
        -const mitigation_success=$DEFAULT_MIT
done

echo "[2/7] EPSS application sweep (epss_app: 0.01-0.95, step 0.05)"
CSV="$OUTPUT_DIR/epss_app_experiment.csv"
echo "epss_app,$HEADER6" > "$CSV"
for v in $(seq 0.01 0.05 0.96); do
    run_prism "$CSV" "$v" \
        -const epss_network=$DEFAULT_NET -const epss_app=$v -const epss_os=$DEFAULT_OS \
        -const sec_measures_eff=$DEFAULT_SEC -const detect_eff=$DEFAULT_DET \
        -const mitigation_success=$DEFAULT_MIT
done

echo "[3/7] EPSS OS sweep (epss_os: 0.01-0.95, step 0.05)"
CSV="$OUTPUT_DIR/epss_os_experiment.csv"
echo "epss_os,$HEADER6" > "$CSV"
for v in $(seq 0.01 0.05 0.96); do
    run_prism "$CSV" "$v" \
        -const epss_network=$DEFAULT_NET -const epss_app=$DEFAULT_APP -const epss_os=$v \
        -const sec_measures_eff=$DEFAULT_SEC -const detect_eff=$DEFAULT_DET \
        -const mitigation_success=$DEFAULT_MIT
done

# ===========================================================
# 2. Defence parameter sweeps (fine: step 0.05)
#    High-severity EPSS scenario:
#      epss_network=0.70 (high active exploitation in the wild)
#      epss_app=0.50     (moderate-high exploitation probability)
#      epss_os=0.30      (moderate OS-level evasion capability)
# ===========================================================

HIGH_NET=0.70
HIGH_APP=0.50
HIGH_OS=0.30

echo "[4/7] Security measures effectiveness sweep (0.0-1.0, step 0.05)"
CSV="$OUTPUT_DIR/sec_measures_experiment.csv"
echo "sec_measures_eff,$HEADER6" > "$CSV"
for v in $(seq 0.0 0.05 1.0); do
    run_prism "$CSV" "$v" \
        -const epss_network=$HIGH_NET -const epss_app=$HIGH_APP -const epss_os=$HIGH_OS \
        -const sec_measures_eff=$v -const detect_eff=$DEFAULT_DET \
        -const mitigation_success=$DEFAULT_MIT
done

echo "[5/7] Detection effectiveness sweep (0.0-1.0, step 0.05)"
CSV="$OUTPUT_DIR/detect_eff_experiment.csv"
echo "detect_eff,$HEADER6" > "$CSV"
for v in $(seq 0.0 0.05 1.0); do
    run_prism "$CSV" "$v" \
        -const epss_network=$HIGH_NET -const epss_app=$HIGH_APP -const epss_os=$HIGH_OS \
        -const sec_measures_eff=$DEFAULT_SEC -const detect_eff=$v \
        -const mitigation_success=$DEFAULT_MIT
done

echo "[6/7] Mitigation success sweep (0.1-1.0, step 0.05)"
CSV="$OUTPUT_DIR/mitigation_success_experiment.csv"
echo "mitigation_success,$HEADER6" > "$CSV"
for v in $(seq 0.10 0.05 1.0); do
    run_prism "$CSV" "$v" \
        -const epss_network=$HIGH_NET -const epss_app=$HIGH_APP -const epss_os=$HIGH_OS \
        -const sec_measures_eff=$DEFAULT_SEC -const detect_eff=$DEFAULT_DET \
        -const mitigation_success=$v
done

# ===========================================================
# 3. Reward evolution over time horizon
#    4 EPSS configurations × T from 10 to 200 (step 5)
#    Columns: T_hours, Pmax_compromised_bounded, Rmin_security_cost, Rmin_mitigation_cost
#
#    Configurations chosen to mirror realistic threat intelligence scenarios:
#      baseline    : low-activity background noise (5%/3%/2%)
#      high_network: network service with active in-the-wild exploitation (90%/3%/2%)
#      high_app    : application with near-certain exploitation likelihood (5%/80%/2%)
#      high_os     : OS-level vulnerability with high persistence/evasion (5%/3%/90%)
# ===========================================================

echo "[7/7] Reward evolution over time horizon (T: 10-200 steps, step 5)"

declare -A CFG_LABELS=(
    ["baseline"]="0.05,0.03,0.02"
    ["high_network"]="0.90,0.03,0.02"
    ["high_app"]="0.05,0.80,0.02"
    ["high_os"]="0.05,0.03,0.90"
)

for cfg in baseline high_network high_app high_os; do
    IFS=',' read -r net app os <<< "${CFG_LABELS[$cfg]}"
    CSV="$OUTPUT_DIR/reward_horizon_${cfg}.csv"
    echo "T_hours,$HEADER3" > "$CSV"
    for t in $(seq 10 5 200); do
        t_hours=$(echo "$t * $STEP_HOURS" | bc)
        run_prism_horizon "$CSV" "$t_hours" \
            -const epss_network=$net -const epss_app=$app -const epss_os=$os \
            -const sec_measures_eff=$DEFAULT_SEC -const detect_eff=$DEFAULT_DET \
            -const mitigation_success=$DEFAULT_MIT \
            -const T=$t
    done
    echo "   Saved: $CSV"
done

echo ""
echo "==========================================="
echo "All EPSS experiments completed!"
echo "Results saved in: $OUTPUT_DIR/"
ls -lh "$OUTPUT_DIR/"*.csv
