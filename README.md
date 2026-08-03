# TaraModelChecking

Probabilistic Threat Analysis and Risk Assessment (TARA) through model checking.

This repository contains the PRISM model, the property specifications and the
experiment scripts accompanying the paper *Probabilistic threat analysis and risk
assessment through model checking* (CyberICPS 2026).

The model is a Markov Decision Process (MDP) representing a networked system under
a multi-stage attack structured along the cyber kill chain. Exploitation
likelihood is taken from the Exploit Prediction Scoring System (EPSS), impact is
encoded as state rewards, and the defender's response is left nondeterministic so
that the model checker synthesises the response policy rather than the analyst
fixing it in advance.

## Contents

| File | Description |
|------|-------------|
| `tara_epss.prism` | The MDP model: 7 kill-chain states, 3 EPSS inputs, 3 defence parameters, 4 reward structures |
| `tara.props` | Six properties evaluated at fixed horizons (20 and 100 days) |
| `tara_horizon.props` | Three properties parametrised by an external horizon `T` |
| `run_experiments_epss.sh` | Main experiments: per-EPSS-layer ranges, defence parameter studies, reward evolution |
| `run_experiments_epss_ext.sh` | Extended experiments: multi-horizon curves, defence-posture overlay, named CVE profiles |
| `plot_results_epss.py` | Generates the figures from the CSV results |
| `requirements.txt` | Python dependencies for plotting |

## Requirements

- [PRISM](https://www.prismmodelchecker.org/) 4.10 or later
- Bash 4 or later (the scripts use associative arrays)
- `bc` (used for the time-horizon arithmetic)
- Python 3.7+ for plotting

## Installation

Install PRISM from <https://www.prismmodelchecker.org/download.php>, then either
add it to your `PATH`:

```bash
export PATH="/path/to/prism-4.10-linux64-x86/bin:$PATH"
```

or pass its location per invocation via the `PRISM` environment variable (see
below). No paths are hardcoded in the scripts.

Install the Python dependencies:

```bash
python3 -m pip install -r requirements.txt
```

## Running

### Model checking a single configuration

All six parameters are supplied on the command line, so the model can be queried
directly without the experiment scripts:

```bash
prism tara_epss.prism tara.props \
    -const epss_network=0.94 -const epss_app=0.97 -const epss_os=0.10 \
    -const sec_measures_eff=0.6 -const detect_eff=0.75 -const mitigation_success=0.75 \
    -const step_hours=24.0
```

For the horizon-parametrised properties, `T` is supplied as well. With
`step_hours=24.0` one model step is one day, so `T=30` is a 30-day window:

```bash
prism tara_epss.prism tara_horizon.props \
    -const epss_network=0.94 -const epss_app=0.97 -const epss_os=0.10 \
    -const sec_measures_eff=0.6 -const detect_eff=0.75 -const mitigation_success=0.75 \
    -const step_hours=24.0 -const T=30
```

### Reproducing the experiments

```bash
chmod +x run_experiments_epss.sh run_experiments_epss_ext.sh
./run_experiments_epss.sh          # main experiments
./run_experiments_epss_ext.sh      # extended experiments
```

If PRISM is not on your `PATH`:

```bash
PRISM=/path/to/prism-4.10-linux64-x86/bin/prism ./run_experiments_epss.sh
```

Results are written as CSV to `experiment_results_epss/`. Both scripts run several
hundred model-checking queries and take a while to complete. Override the output
location with `OUTPUT_DIR=/some/path`.

### Plotting

```bash
python3 plot_results_epss.py
```

Figures are written to `plots_epss/`. To plot a results set held elsewhere:

```bash
RESULTS_DIR=/path/to/results PLOTS_DIR=/path/to/figures python3 plot_results_epss.py
```

## Model parameters

All parameters are undefined constants in the model and must be supplied at
verification time.

| Parameter | Range | Meaning |
|-----------|-------|---------|
| `epss_network` | [0, 1] | EPSS score of the network-facing vulnerability (initial access) |
| `epss_app` | [0, 1] | EPSS score at the application layer (execution/exploitation) |
| `epss_os` | [0, 1] | EPSS score at the operating system layer (persistence/evasion) |
| `sec_measures_eff` | [0, 1] | Effectiveness of preventive controls |
| `detect_eff` | [0, 1] | Effectiveness of detective controls |
| `mitigation_success` | [0, 1] | Probability that a response action contains an active attack |
| `step_hours` | > 0 | Hours per model step; 24.0 gives a daily monitoring cycle |
| `T` | integer | Time horizon in steps (`tara_horizon.props` only) |

### States

| `s` | State |
|-----|-------|
| 0 | Secure |
| 1 | Vulnerability present, undetected |
| 2 | Vulnerability detected |
| 3 | Exploited, attacker undetected |
| 4 | Attack in progress, detected |
| 5 | Mitigation applied |
| 6 | Compromised |

States 2 and 4 carry the defender's nondeterministic choices
(`apply_mitigation`/`ignore` and `mitigate_attack`/`no_mitigation`). The
nondeterminism represents the absence of a committed response policy, not random
behaviour: `Pmax`/`Pmin` and `Rmin`/`Rmax` therefore bound the risk from either
side rather than giving a point estimate.

### Reward structures

| Reward | Meaning |
|--------|---------|
| `security_cost` | Per-step state cost, mapped to the TARA impact categories |
| `mitigation_cost` | Cost of proactive (3) and reactive (4) mitigation actions |
| `dwell_time` | Hours accumulated in the undetected-exploitation state |
| `time` | Hours accumulated per step, for bounded-horizon analysis |

## Default experiment configurations

The scripts use these values for parameters that are not being varied:

- Low-exposure background: `epss_network=0.05`, `epss_app=0.03`, `epss_os=0.02`
- High-severity profile: `epss_network=0.70`, `epss_app=0.50`, `epss_os=0.30`
- Baseline defence: `sec_measures_eff=0.60`, `detect_eff=0.75`, `mitigation_success=0.75`
- Step size: `step_hours=24.0`

Note that PRISM may not converge on the unbounded expected-time property at very
low EPSS values; the scripts record such cells as empty and continue, which is why
strict shell error handling is deliberately not enabled.

## Citation

```bibtex
@inproceedings{lenard2026tara,
  author    = {Lenard, Teri and Benyahya, Meriem and Collen, Anastasija},
  title     = {Probabilistic threat analysis and risk assessment through model checking},
  booktitle = {Computer Security. ESORICS 2026 International Workshops (CyberICPS)},
  year      = {2026},
  publisher = {Springer}
}
```

## License

MIT — see [LICENSE](LICENSE).
