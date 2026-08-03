#!/usr/bin/env python3
"""
PRISM TARA-EPSS Model Results Plotter

Generates publication-quality plots from PRISM model-checking results
using EPSS (Exploit Prediction Scoring System) inputs:
  - Per-EPSS-type impact curves (network vs app vs OS)
  - Reward evolution over time horizon
  - Security effectiveness sensitivity
  - Detection effectiveness sensitivity
  - Mitigation success sensitivity
  - Publication summary dashboard

EPSS scores represent P(exploitation within 30 days) per CVE. The model uses
these scores directly as per-step values rather than rescaling them to the step
length; this is a deliberate simplification, and is recorded as a limitation in
the accompanying paper.

Plot conventions:
  - X-axis [0, 1] for EPSS parameter ranges
  - Threshold annotations at EPSS=0.10 (medium-high risk) and EPSS=0.50 (active exploitation)
  - Scenario labels show EPSS values
"""

import pandas as pd
import matplotlib.pyplot as plt
import matplotlib.ticker as ticker
import numpy as np
import os
from pathlib import Path

plt.style.use('seaborn-v0_8-whitegrid')
plt.rcParams.update({
    'font.size': 16,
    'axes.titlesize': 17,
    'axes.labelsize': 16,
    'legend.fontsize': 15,
    'lines.linewidth': 2.5,
    'lines.markersize': 5,
})

# Input/output directories, resolved relative to this file so the script can be
# run from any working directory. Override with the RESULTS_DIR / PLOTS_DIR
# environment variables, e.g. to plot a results set stored elsewhere:
#     RESULTS_DIR=/path/to/results python3 plot_results_epss.py
_HERE = Path(__file__).resolve().parent

RESULTS_DIR = os.environ.get('RESULTS_DIR', str(_HERE / 'experiment_results_epss'))
PLOTS_DIR   = os.environ.get('PLOTS_DIR',   str(_HERE / 'plots_epss'))

# Hours per model step — must match STEP_HOURS in run_experiments_epss.sh
STEP_HOURS  = 24.0   # 24 = daily monitoring cycle


def hours_label(h):
    """Return a human-readable string: '720 h (30 d)'."""
    days = h / 24
    if days >= 1:
        return f'{h:.0f} h ({days:.0f} d)'
    return f'{h:.1f} h'


# ── EPSS thresholds for annotation ───────────────────────────────────────────
# EPSS=0.10 : ~10% chance of exploitation in 30d — medium-high, warrants monitoring
# EPSS=0.50 : ~50% chance of exploitation in 30d — active exploitation in the wild
EPSS_THRESH_MED  = 0.10
EPSS_THRESH_HIGH = 0.50

# Grayscale palette — distinguish lines via marker + linestyle, not hue
EPSS_COLORS  = {
    'network': '#000000',   # black       — Initial Access
    'app':     '#555555',   # dark gray   — Exploitation
    'os':      '#999999',   # medium gray — Evasion/Persistence
}
EPSS_MARKERS = {'network': 'o', 'app': 's', 'os': '^'}
EPSS_LINESTYLES = {'network': '-', 'app': '--', 'os': ':'}
EPSS_LABELS  = {
    'network': 'EPSS-Network (Initial Access)',
    'app':     'EPSS-App (Exploitation)',
    'os':      'EPSS-OS (Evasion/Persistence)',

}

HORIZON_COLORS = {
    'baseline':     '#bbbbbb',
    'high_network': '#000000',
    'high_app':     '#555555',
    'high_os':      '#999999',
}
HORIZON_LINESTYLES = {
    'baseline':     ':',
    'high_network': '-',
    'high_app':     '--',
    'high_os':      '-.',
}
HORIZON_MARKERS = {
    'baseline':     'x',
    'high_network': 'o',
    'high_app':     's',
    'high_os':      '^',
}
HORIZON_LABELS = {
    'baseline':     'Baseline (net=0.05, app=0.03, os=0.02)',
    'high_network': 'High EPSS-Network (=0.90)',
    'high_app':     'High EPSS-App (=0.80)',
    'high_os':      'High EPSS-OS (=0.90)',
}

METRIC_LABELS = {
    'Pmax_compromised_20d':      'P(Compromised ≤20 days) [worst-case]',
    'Rmax_time_compromised':     'Expected Time to Compromise [hours, max]',
    'Pmin_compromised_100d':     'P(Compromised ≤100 days) [best-case, defender]',
    'Rmin_security_cost':        'Expected Security Cost [min, 100-day horizon]',
    'Rmax_security_cost':        'Expected Security Cost [max, 100-day horizon]',
    'Rmax_dwell_time':           'Expected Attacker Dwell Time [hours, max]',
    'Pmax_compromised_bounded':  'P(Compromised within T hours)',
}

METRIC_HIGHER_IS_BAD = {
    'Pmax_compromised_20d':  True,
    'Rmax_time_compromised': False,   # more time before compromise = better
    'Pmin_compromised_100d': True,
    'Rmin_security_cost':    True,
    'Rmax_security_cost':    True,
    'Rmax_dwell_time':       True,
}


# ---------------------------------------------------------------------------
# I/O helpers
# ---------------------------------------------------------------------------

def load_csv(filename):
    fp = os.path.join(RESULTS_DIR, filename)
    df = pd.read_csv(fp)
    df = df.replace('Infinity', np.inf)
    for col in df.columns:
        df[col] = pd.to_numeric(df[col], errors='coerce')
    return df


def save_fig(fig, name):
    path = os.path.join(PLOTS_DIR, name)
    fig.savefig(path, dpi=300, bbox_inches='tight', format='pdf')
    plt.close(fig)
    print(f'  Saved: {path}')


def add_epss_thresholds(ax, orientation='vertical'):
    """Add standard EPSS risk-threshold lines to an axis."""
    if orientation == 'vertical':
        ax.axvline(EPSS_THRESH_MED,  color='#666666', linestyle=(0, (3, 3)), linewidth=1.2,
                   alpha=0.9, label=f'EPSS={EPSS_THRESH_MED} (medium-high risk)')
        ax.axvline(EPSS_THRESH_HIGH, color='#000000', linestyle=(0, (1, 2)), linewidth=1.4,
                   alpha=0.9, label=f'EPSS={EPSS_THRESH_HIGH} (active exploitation)')
    else:
        ax.axhline(EPSS_THRESH_MED,  color='#666666', linestyle=(0, (3, 3)), linewidth=1.2,
                   alpha=0.9, label=f'EPSS={EPSS_THRESH_MED}')
        ax.axhline(EPSS_THRESH_HIGH, color='#000000', linestyle=(0, (1, 2)), linewidth=1.4,
                   alpha=0.9, label=f'EPSS={EPSS_THRESH_HIGH}')


# ---------------------------------------------------------------------------
# 1. EPSS TYPE COMPARISON
#    Three curves (network / app / os) on the same axes for each key metric.
# ---------------------------------------------------------------------------

def plot_epss_comparison():
    """
    Show how the three EPSS types affect security outcomes differently.
    epss_network drives initial exposure,
    epss_app drives exploitation speed (via per-step daily rate),
    epss_os is used directly as attacker evasion sophistication proxy.
    """
    data = {
        'network': load_csv('epss_network_experiment.csv').rename(
                       columns={'epss_network': 'epss_score'}),
        'app':     load_csv('epss_app_experiment.csv').rename(
                       columns={'epss_app': 'epss_score'}),
        'os':      load_csv('epss_os_experiment.csv').rename(
                       columns={'epss_os': 'epss_score'}),
    }

    metrics = [
        ('Rmax_time_compromised',
         'Expected Time to Compromise\n(hours, maximised)',
         False, True),
        ('Rmin_security_cost',
         'Expected Security Cost\n(100-day horizon, minimised)',
         False, False),
        ('Rmax_security_cost',
         'Expected Security Cost\n(100-day horizon, maximised)',
         False, False),
    ]

    fig, axes = plt.subplots(1, 3, figsize=(16, 5))
    # fig.suptitle(
    #     'TARA-EPSS: Impact of Exploit Probability by Vulnerability Layer',
    #     fontsize=14, fontweight='bold', y=1.02
    # )

    for ax, (metric, ylabel, is_prob, is_time) in zip(axes, metrics):
        for epss_type, df in data.items():
            finite = df[~np.isinf(df[metric])]
            ax.plot(
                finite['epss_score'], finite[metric],
                color=EPSS_COLORS[epss_type],
                marker=EPSS_MARKERS[epss_type],
                linestyle=EPSS_LINESTYLES[epss_type],
                label=EPSS_LABELS[epss_type],
                zorder=3,
            )
            inf_rows = df[np.isinf(df[metric])]
            if not inf_rows.empty:
                yfinite_max = finite[metric].max() if not finite.empty else 1.0
                ax.scatter(
                    inf_rows['epss_score'],
                    [yfinite_max * 1.15] * len(inf_rows),
                    marker='*', s=120,
                    color=EPSS_COLORS[epss_type], zorder=4,
                )

        ax.set_xlabel('EPSS Score (0–1, P(exploit in 30 days))', labelpad=6)
        ax.set_ylabel(ylabel)
        ax.set_xlim(-0.02, 1.02)
        ax.xaxis.set_major_locator(ticker.MultipleLocator(0.1))
        if is_prob:
            ax.set_ylim(-0.05, 1.05)
        ax.grid(True, alpha=0.4)
        ax.legend(loc='best', fontsize=15)

        if is_time:
            ax2 = ax.twinx()
            ylim = ax.get_ylim()
            ax2.set_ylim(ylim[0] / 24, ylim[1] / 24)
            ax2.set_ylabel('Days', color='#555555')
            ax2.tick_params(axis='y', labelcolor='#555555')

    axes[0].set_title('Time to Compromise\n(↑ better)')
    axes[1].set_title('Security Cost\n(↓ better)')
    axes[2].set_title('Worst-Case Security Cost\n(↓ better)')

    fig.tight_layout()
    save_fig(fig, 'epss_comparison.pdf')


# ---------------------------------------------------------------------------
# 2. REWARD EVOLUTION OVER TIME HORIZON
# ---------------------------------------------------------------------------

def plot_reward_evolution():
    """
    Show how risk and cost accumulate over time for different EPSS scenarios.
    """
    configs = ['baseline', 'high_network', 'high_app', 'high_os']
    data = {}
    for cfg in configs:
        try:
            data[cfg] = load_csv(f'reward_horizon_{cfg}.csv')
        except FileNotFoundError:
            print(f'  Warning: reward_horizon_{cfg}.csv not found, skipping.')

    if not data:
        print('  No reward horizon data found.')
        return

    metrics = [
        ('Pmax_compromised_bounded',
         'P(Compromised within T hours)',
         True,
         'Risk Accumulation Curve'),
        ('Rmin_security_cost',
         'Expected Cumulative Security Cost',
         False,
         'Security Cost Evolution'),
        ('Rmin_mitigation_cost',
         'Expected Cumulative Mitigation Cost',
         False,
         'Mitigation Cost Accumulation'),
    ]

    fig, axes = plt.subplots(1, 3, figsize=(17, 5))
    # fig.suptitle(
    #     'TARA-EPSS: Risk & Cost Evolution over Time Horizon\n'
    #     '(sec_measures_eff=0.6, detect_eff=0.75, mitigation_success=0.75)',
    #     fontsize=13, fontweight='bold', y=1.02
    # )

    t_col = 'T_hours' if 'T_hours' in next(iter(data.values())).columns else 'T'

    for ax, (metric, ylabel, is_prob, title) in zip(axes, metrics):
        for cfg, df in data.items():
            finite = df[~np.isinf(df[metric])]
            ax.plot(
                finite[t_col], finite[metric],
                color=HORIZON_COLORS[cfg],
                linestyle=HORIZON_LINESTYLES[cfg],
                marker=HORIZON_MARKERS[cfg],
                markevery=max(1, len(finite) // 10),
                label=HORIZON_LABELS[cfg],
                zorder=3,
            )
            ax.fill_between(
                finite[t_col], finite[metric],
                alpha=0.05, color=HORIZON_COLORS[cfg],
            )

        ax.set_xlabel('Time Horizon (hours)', labelpad=6)
        ax.set_ylabel(ylabel)
        ax.set_title(title)

        ax2 = ax.twiny()
        xlim = ax.get_xlim()
        ax2.set_xlim(xlim[0] / 24, xlim[1] / 24)
        ax2.set_xlabel('Days', labelpad=4, color='#555555')
        ax2.tick_params(axis='x', labelcolor='#555555')

        if is_prob:
            ax.set_ylim(-0.02, 1.05)
            ax.axhline(0.5, color='#000000', linestyle=(0, (1, 2)), linewidth=1,
                       label='50% risk threshold')
        ax.grid(True, alpha=0.4)
        ax.legend(loc='upper left', fontsize=15)

    fig.tight_layout()
    save_fig(fig, 'reward_evolution.pdf')


# ---------------------------------------------------------------------------
# 3. SECURITY MEASURES EFFECTIVENESS
# ---------------------------------------------------------------------------

def plot_security_measures():
    df = load_csv('sec_measures_experiment.csv')

    metrics = [
        ('Rmax_time_compromised',    'Time to Compromise [hours, max]',   False),
        ('Rmin_security_cost',       'Security Cost [min, 100-day]',      False),
        ('Rmax_security_cost',       'Security Cost [max, 100-day]',      False),
        ('Pmax_compromised_20d',     'P(Compromised ≤20d) [worst-case]',  True),
        ('Pmin_compromised_100d',    'P(Compromised ≤100d) [best-case]',  True),
        ('Rmax_dwell_time',          'Attacker Dwell Time [hours, max]',  False),
    ]

    fig, axes = plt.subplots(2, 3, figsize=(16, 9))
    axes = axes.flatten()
    # fig.suptitle(
    #     'TARA-EPSS: Effect of Security Measures Effectiveness\n'
    #     '(epss_net=0.70, epss_app=0.50, epss_os=0.30 | detect_eff=0.75, mit_success=0.75)',
    #     fontsize=13, fontweight='bold'
    # )

    for ax, (col, ylabel, is_prob) in zip(axes, metrics):
        finite = df[~np.isinf(df[col])]
        ax.plot(
            finite['sec_measures_eff'], finite[col],
            color='#000000', marker='o', markersize=4,
        )
        inf_rows = df[np.isinf(df[col])]
        if not inf_rows.empty:
            yfinite_max = finite[col].max() if not finite.empty else 1.0
            ax.scatter(
                inf_rows['sec_measures_eff'],
                [yfinite_max * 1.15] * len(inf_rows),
                marker='^', s=100, color='#000000',
                zorder=5, label='∞ (never compromised)',
            )
            ax.legend(fontsize=15)

        ax.set_xlabel('Security Effectiveness (0–1)')
        ax.set_ylabel(ylabel)
        ax.set_title(col.replace('_', ' ').title())
        if is_prob:
            ax.set_ylim(-0.05, 1.05)
        ax.grid(True, alpha=0.4)

    fig.tight_layout()
    save_fig(fig, 'sec_measures_plots.pdf')


# ---------------------------------------------------------------------------
# 4. MITIGATION SUCCESS PROBABILITY
# ---------------------------------------------------------------------------

def plot_mitigation_success():
    df = load_csv('mitigation_success_experiment.csv')

    metrics = [
        ('Rmax_time_compromised',    'Time to Compromise [hours, max]',   False),
        ('Rmin_security_cost',       'Security Cost [min, 100-day]',      False),
        ('Rmax_security_cost',       'Security Cost [max, 100-day]',      False),
        ('Pmax_compromised_20d',     'P(Compromised ≤20d) [worst-case]',  True),
        ('Pmin_compromised_100d',    'P(Compromised ≤100d) [best-case]',  True),
        ('Rmax_dwell_time',          'Attacker Dwell Time [hours, max]',  False),
    ]

    fig, axes = plt.subplots(2, 3, figsize=(16, 9))
    axes = axes.flatten()
    # fig.suptitle(
    #     'TARA-EPSS: Effect of Mitigation Success Probability\n'
    #     '(epss_net=0.70, epss_app=0.50, epss_os=0.30 | sec_eff=0.6, detect_eff=0.75)',
    #     fontsize=13, fontweight='bold'
    # )

    for ax, (col, ylabel, is_prob) in zip(axes, metrics):
        finite = df[~np.isinf(df[col])]
        ax.plot(
            finite['mitigation_success'], finite[col],
            color='#000000', marker='s', markersize=4,
        )
        inf_rows = df[np.isinf(df[col])]
        if not inf_rows.empty:
            yfinite_max = finite[col].max() if not finite.empty else 1.0
            ax.scatter(
                inf_rows['mitigation_success'],
                [yfinite_max * 1.15] * len(inf_rows),
                marker='^', s=100, color='#000000',
                zorder=5, label='∞',
            )
            ax.legend(fontsize=15)

        ax.set_xlabel('Mitigation Success Probability (0–1)')
        ax.set_ylabel(ylabel)
        ax.set_title(col.replace('_', ' ').title())
        if is_prob:
            ax.set_ylim(-0.05, 1.05)
        ax.grid(True, alpha=0.4)

    fig.tight_layout()
    save_fig(fig, 'mitigation_success_plots.pdf')


# ---------------------------------------------------------------------------
# 5. DETECTION EFFECTIVENESS
# ---------------------------------------------------------------------------

def plot_detect_eff():
    df = load_csv('detect_eff_experiment.csv')

    metrics = [
        ('Rmax_time_compromised',    'Time to Compromise [hours, max]',   False),
        ('Rmin_security_cost',       'Security Cost [min, 100-day]',      False),
        ('Rmax_security_cost',       'Security Cost [max, 100-day]',      False),
        ('Pmax_compromised_20d',     'P(Compromised ≤20d) [worst-case]',  True),
        ('Pmin_compromised_100d',    'P(Compromised ≤100d) [best-case]',  True),
        ('Rmax_dwell_time',          'Attacker Dwell Time [hours, max]',  False),
    ]

    fig, axes = plt.subplots(2, 3, figsize=(16, 9))
    axes = axes.flatten()
    # fig.suptitle(
    #     'TARA-EPSS: Effect of Detection Effectiveness\n'
    #     '(epss_net=0.70, epss_app=0.50, epss_os=0.30 | sec_eff=0.6, mit_success=0.75)',
    #     fontsize=13, fontweight='bold'
    # )

    for ax, (col, ylabel, is_prob) in zip(axes, metrics):
        finite = df[~np.isinf(df[col])]
        ax.plot(
            finite['detect_eff'], finite[col],
            color='#000000', marker='D', markersize=4,
        )
        inf_rows = df[np.isinf(df[col])]
        if not inf_rows.empty:
            yfinite_max = finite[col].max() if not finite.empty else 1.0
            ax.scatter(
                inf_rows['detect_eff'],
                [yfinite_max * 1.15] * len(inf_rows),
                marker='^', s=100, color='#000000',
                zorder=5, label='∞ (never compromised)',
            )
            ax.legend(fontsize=15)

        ax.set_xlabel('Detection Effectiveness (0–1)')
        ax.set_ylabel(ylabel)
        ax.set_title(col.replace('_', ' ').title())
        if is_prob:
            ax.set_ylim(-0.05, 1.05)
        ax.grid(True, alpha=0.4)

    fig.tight_layout()
    save_fig(fig, 'detect_eff_plots.pdf')


# ---------------------------------------------------------------------------
# 6. SUMMARY PANELS (each saved as a standalone figure)
#    Key TARA-EPSS takeaways, one PDF per panel.
# ---------------------------------------------------------------------------

def plot_summary_epss_resilience():
    """Panel 1: EPSS layer impact on expected time-to-compromise."""
    fig, ax = plt.subplots(figsize=(8, 6))
    for epss_type, fname, col_key in [
        ('network', 'epss_network_experiment.csv', 'epss_network'),
        ('app',     'epss_app_experiment.csv',     'epss_app'),
        ('os',      'epss_os_experiment.csv',      'epss_os'),
    ]:
        df = load_csv(fname)
        finite = df[~np.isinf(df['Rmax_time_compromised'])]
        ax.plot(
            finite[col_key], finite['Rmax_time_compromised'],
            color=EPSS_COLORS[epss_type],
            marker=EPSS_MARKERS[epss_type],
            linestyle=EPSS_LINESTYLES[epss_type],
            label=EPSS_LABELS[epss_type],
        )
    ax.set_xlabel('EPSS Score (0–1)')
    ax.set_ylabel('Expected Time to Compromise (hours)')
    ax.set_title('EPSS Impact on Resilience\n(↑ better)')
    ax2 = ax.twinx()
    ylim = ax.get_ylim()
    ax2.set_ylim(ylim[0] / 24, ylim[1] / 24)
    ax2.set_ylabel('Days', color='#555555')
    ax2.tick_params(axis='y', labelcolor='#555555')
    ax.legend(fontsize=15)
    ax.grid(True, alpha=0.4)
    ax.set_xlim(-0.02, 1.02)
    fig.tight_layout()
    save_fig(fig, 'summary_epss_resilience.pdf')


def plot_summary_defence_comparison():
    """Panel 2: Three defence levers vs expected security cost."""
    fig, ax = plt.subplots(figsize=(8, 6))
    levers = [
        ('sec_measures_experiment.csv',       'sec_measures_eff',   'Prevention (sec_measures_eff)',  '#000000', 'o', '-'),
        ('detect_eff_experiment.csv',         'detect_eff',         'Detection (detect_eff)',          '#555555', 'D', '--'),
        ('mitigation_success_experiment.csv', 'mitigation_success', 'Response (mitigation_success)',  '#999999', 's', ':'),
    ]
    for fname, col, label, color, marker, linestyle in levers:
        df = load_csv(fname)
        finite = df[~np.isinf(df['Rmin_security_cost'])]
        ax.plot(finite[col], finite['Rmin_security_cost'],
                color=color, marker=marker, linestyle=linestyle,
                markersize=5, label=label)
    ax.set_xlabel('Defence Parameter Value (0–1)')
    ax.set_ylabel('Expected Security Cost (100-day window)')
    ax.set_title('Defence Comparison\n(↓ better)')
    ax.legend(fontsize=15)
    ax.grid(True, alpha=0.4)
    fig.tight_layout()
    save_fig(fig, 'summary_defence_comparison.pdf')


def plot_summary_network_exposure():
    """Panel 3: EPSS-network vs compromise probability with thresholds."""
    fig, ax = plt.subplots(figsize=(8, 6))
    df = load_csv('epss_network_experiment.csv')
    finite = df[~np.isinf(df['Pmin_compromised_100d'])]
    ax.plot(
        finite['epss_network'], finite['Pmin_compromised_100d'],
        color='#000000', marker='o', markersize=5, linestyle='-',
        label='P(Compromised ≤100d) [best-case]',
    )
    finite2 = df[~np.isinf(df['Pmax_compromised_20d'])]
    ax.plot(
        finite2['epss_network'], finite2['Pmax_compromised_20d'],
        color='#777777', marker='s', markersize=5, linestyle='--',
        label='P(Compromised ≤20d) [worst-case]',
    )
    ax.set_xlabel('EPSS-Network Score (0–1)')
    ax.set_ylabel('Compromise Probability')
    ax.set_title('Network Exposure vs Compromise Probability')
    ax.set_ylim(-0.05, 1.05)
    ax.set_xlim(-0.02, 1.02)
    ax.legend(fontsize=15)
    ax.grid(True, alpha=0.4)
    fig.tight_layout()
    save_fig(fig, 'summary_network_exposure.pdf')


def plot_summary_mitigation_effectiveness():
    """Panel 4: Mitigation success vs expected time to compromise."""
    fig, ax = plt.subplots(figsize=(8, 6))
    df = load_csv('mitigation_success_experiment.csv')
    finite = df[~np.isinf(df['Rmax_time_compromised'])]
    ax.plot(
        finite['mitigation_success'], finite['Rmax_time_compromised'],
        color='#000000', marker='s', markersize=5,
    )
    ax.fill_between(
        finite['mitigation_success'], finite['Rmax_time_compromised'],
        alpha=0.12, color='#777777',
    )
    ax2 = ax.twinx()
    ylim = ax.get_ylim()
    ax2.set_ylim(ylim[0] / 24, ylim[1] / 24)
    ax2.set_ylabel('Days', color='#555555')
    ax2.tick_params(axis='y', labelcolor='#555555')
    ax.set_xlabel('Mitigation Success Probability')
    ax.set_ylabel('Expected Time to Compromise (hours)')
    ax.set_title('Mitigation Effectiveness vs Time to Compromise\n(↑ better)')
    ax.grid(True, alpha=0.4)
    fig.tight_layout()
    save_fig(fig, 'summary_mitigation_effectiveness.pdf')


def plot_summary():
    """Render all four summary panels as separate figures."""
    plot_summary_epss_resilience()
    plot_summary_defence_comparison()
    plot_summary_network_exposure()
    plot_summary_mitigation_effectiveness()


# ---------------------------------------------------------------------------
# 7. EXTENDED NETWORK-EXPOSURE EXPERIMENTS
#    Source: run_experiments_epss_ext.sh
#    Each function emits a standalone PDF.
# ---------------------------------------------------------------------------

# Horizons used by experiments 1 and 4 (days = steps when STEP_HOURS = 24)
EXT_HORIZONS_DAYS = [30, 60, 100, 200]

# Grayscale shades from light (short horizon) to black (long horizon)
EXT_HORIZON_SHADES = {
    7:   '#cccccc',
    14:  '#aaaaaa',
    30:  '#888888',
    60:  '#666666',
    100: '#333333',
    200: '#000000',
}
EXT_HORIZON_MARKERS = {7: 'x', 14: 'v', 30: 'D', 60: '^', 100: 's', 200: 'o'}
EXT_HORIZON_LINESTYLES = {
    7:   ':',
    14:  (0, (1, 1)),
    30:  '-.',
    60:  (0, (3, 1, 1, 1)),
    100: '--',
    200: '-',
}

# Defence-posture palette (grayscale + linestyles + markers)
POSTURE_STYLE = {
    'weak':         {'color': '#000000', 'linestyle': '-',  'marker': 'o',
                     'label': 'Weak (sec=0.30, det=0.40, mit=0.40)'},
    'baseline':     {'color': '#444444', 'linestyle': '--', 'marker': 's',
                     'label': 'Baseline (sec=0.60, det=0.75, mit=0.75)'},
    'detect_focus': {'color': '#777777', 'linestyle': '-.', 'marker': 'D',
                     'label': 'Detection-focus (sec=0.30, det=0.90, mit=0.40)'},
    'strong':       {'color': '#bbbbbb', 'linestyle': ':',  'marker': '^',
                     'label': 'Strong (sec=0.85, det=0.90, mit=0.90)'},
}

# CVE benchmark palette
CVE_STYLE = {
    'Log4Shell':      {'color': '#000000', 'linestyle': '-',  'marker': 'o',
                       'label': 'Log4Shell (CVE-2021-44228)'},
    'EternalBlue':    {'color': '#333333', 'linestyle': '--', 'marker': 's',
                       'label': 'EternalBlue (CVE-2017-0144)'},
    'Heartbleed':     {'color': '#666666', 'linestyle': '-.', 'marker': '^',
                       'label': 'Heartbleed (CVE-2014-0160)'},
    'PrintNightmare': {'color': '#999999', 'linestyle': ':',  'marker': 'D',
                       'label': 'PrintNightmare (CVE-2021-34527)'},
    'LowBaseline':    {'color': '#bbbbbb', 'linestyle': (0, (1, 1)),
                       'marker': 'x',
                       'label': 'Low-EPSS baseline (0.02/0.02/0.02)'},
}


def plot_ext_multi_horizon():
    """Extension 1: EPSS-network sweep, one curve per time horizon."""
    df = load_csv('ext_multi_horizon.csv')
    fig, ax = plt.subplots(figsize=(8, 6))

    for t in EXT_HORIZONS_DAYS:
        sub = df[df['T_days'] == t].sort_values('epss_network')
        finite = sub[~np.isinf(sub['Pmax_compromised_bounded'])]
        ax.plot(
            finite['epss_network'], finite['Pmax_compromised_bounded'],
            color=EXT_HORIZON_SHADES[t],
            linestyle=EXT_HORIZON_LINESTYLES[t],
            marker=EXT_HORIZON_MARKERS[t],
            markersize=5,
            label=f'T = {t} days',
        )

    ax.set_xlabel('EPSS-Network Score (0–1)')
    ax.set_ylabel('P(Compromised within T days)  [worst-case]')
    ax.set_title('Risk Accumulation across Time Horizons\n'
                 '(EPSS-Network sweep; epss_app=0.03, epss_os=0.02)')
    ax.set_xlim(-0.02, 1.02)
    ax.set_ylim(-0.02, 1.05)
    ax.grid(True, alpha=0.4)
    ax.legend(loc='lower right', fontsize=12, ncol=2)
    fig.tight_layout()
    save_fig(fig, 'ext_multi_horizon.pdf')


def plot_ext_defence_posture():
    """Extension 2: EPSS-network sweep under four defence postures."""
    postures = ['weak', 'baseline', 'detect_focus', 'strong']
    data = {}
    for p in postures:
        try:
            data[p] = load_csv(f'ext_defence_{p}.csv').sort_values('epss_network')
        except FileNotFoundError:
            print(f'  Warning: ext_defence_{p}.csv not found, skipping.')

    if not data:
        print('  No defence-posture data found.')
        return

    fig, ax = plt.subplots(figsize=(8, 6))

    # Shaded envelope between weakest and strongest, if both present
    if 'weak' in data and 'strong' in data:
        w = data['weak']
        s = data['strong']
        common = sorted(set(w['epss_network']).intersection(s['epss_network']))
        w_y = [w[w['epss_network'] == x]['Pmax_compromised_bounded'].values[0]
               for x in common]
        s_y = [s[s['epss_network'] == x]['Pmax_compromised_bounded'].values[0]
               for x in common]
        ax.fill_between(common, s_y, w_y,
                        color='#dddddd', alpha=0.6, zorder=1,
                        label='Defence-modulated risk zone')

    for p in postures:
        if p not in data:
            continue
        finite = data[p][~np.isinf(data[p]['Pmax_compromised_bounded'])]
        style = POSTURE_STYLE[p]
        ax.plot(
            finite['epss_network'], finite['Pmax_compromised_bounded'],
            color=style['color'], linestyle=style['linestyle'],
            marker=style['marker'], markersize=5,
            label=style['label'], zorder=3,
        )

    add_epss_thresholds(ax)
    ax.set_xlabel('EPSS-Network Score (0–1)')
    ax.set_ylabel('P(Compromised within 100 days)  [worst-case]')
    ax.set_title('Network Exposure vs Compromise Probability\n'
                 'under Different Defence Postures (T=100 days)')
    ax.set_xlim(-0.02, 1.02)
    ax.set_ylim(-0.02, 1.05)
    ax.grid(True, alpha=0.4)
    ax.legend(loc='lower right', fontsize=12)
    fig.tight_layout()
    save_fig(fig, 'ext_defence_posture.pdf')


def plot_ext_cve_benchmarks():
    """Extension 4: compromise probability over time horizon for named CVEs."""
    df = load_csv('ext_cve_benchmarks.csv')

    # cve_name is non-numeric, so load_csv set it to NaN — reload manually
    raw = pd.read_csv(os.path.join(RESULTS_DIR, 'ext_cve_benchmarks.csv'))
    raw = raw.replace('Infinity', np.inf)
    for col in raw.columns:
        if col != 'cve_name':
            raw[col] = pd.to_numeric(raw[col], errors='coerce')

    fig, ax = plt.subplots(figsize=(8, 6))

    for cve in ['Log4Shell', 'EternalBlue', 'Heartbleed',
                'PrintNightmare', 'LowBaseline']:
        sub = raw[raw['cve_name'] == cve].sort_values('T_days')
        finite = sub[~np.isinf(sub['Pmax_compromised_bounded'])]
        if finite.empty:
            continue
        style = CVE_STYLE[cve]
        ax.plot(
            finite['T_days'], finite['Pmax_compromised_bounded'],
            color=style['color'], linestyle=style['linestyle'],
            marker=style['marker'], markersize=6,
            label=style['label'], zorder=3,
        )

    ax.axhline(0.5, color='#888888', linestyle=(0, (1, 2)), linewidth=1,
               label='50% risk threshold')
    ax.set_xlabel('Time Horizon (days)')
    ax.set_ylabel('P(Compromised within T days)  [worst-case]')
    ax.set_title('Compromise Risk Accumulation for Real-World CVE Profiles\n'
                 '(baseline defences: sec=0.60, det=0.75, mit=0.75)')
    ax.set_xlim(0, 210)
    ax.set_ylim(-0.02, 1.05)
    ax.grid(True, alpha=0.4)
    ax.legend(loc='lower right', fontsize=11)
    fig.tight_layout()
    save_fig(fig, 'ext_cve_benchmarks.pdf')


def plot_extensions():
    """Render the extended Network-Exposure figures."""
    plot_ext_multi_horizon()
    plot_ext_defence_posture()
    plot_ext_cve_benchmarks()


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main():
    print('PRISM TARA-EPSS Results Plotter')
    print('=' * 45)

    if not os.path.exists(RESULTS_DIR):
        print(f'Error: {RESULTS_DIR}/ not found. Run run_experiments_epss.sh first.')
        return

    os.makedirs(PLOTS_DIR, exist_ok=True)

    tasks = [
        ('EPSS type comparison',        plot_epss_comparison),
        ('Reward evolution',            plot_reward_evolution),
        ('Security measures',           plot_security_measures),
        ('Detection effectiveness',     plot_detect_eff),
        ('Mitigation success',          plot_mitigation_success),
        ('Summary panels',              plot_summary),
        ('Extended network exposure',   plot_extensions),
    ]

    for label, fn in tasks:
        print(f'\n[{label}]')
        try:
            fn()
        except Exception as e:
            import traceback
            print(f'  ERROR: {e}')
            traceback.print_exc()

    print('\n' + '=' * 45)
    print(f'All plots saved in {PLOTS_DIR}/:')
    for f in sorted(os.listdir(PLOTS_DIR)):
        if f.endswith('.pdf'):
            sz = os.path.getsize(os.path.join(PLOTS_DIR, f)) // 1024
            print(f'  {f}  ({sz} KB)')


if __name__ == '__main__':
    main()
