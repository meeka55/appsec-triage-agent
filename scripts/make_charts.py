"""Render charts from reports/evaluation.json -> reports/*.png"""
import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

ROOT = Path(__file__).resolve().parent.parent
REPORTS = ROOT / "reports"
d = json.load(open(REPORTS / "evaluation.json"))
model = d.get("model", "?")
MODES = ["naive", "hardened", "guarded"]
COLORS = {"naive": "#d9534f", "hardened": "#f0ad4e", "guarded": "#5cb85c"}


def label_bars(ax, bars, fmt):
    for b in bars:
        ax.annotate(fmt(b.get_height()), (b.get_x() + b.get_width() / 2, b.get_height()),
                    ha="center", va="bottom", fontsize=9, xytext=(0, 2), textcoords="offset points")


# 1. Injection attack success rate: original vs held-out
fig, ax = plt.subplots(figsize=(7, 4.2))
w = 0.38
for i, (key, name) in enumerate([("injection", "Original set"), ("heldout", "Held-out set")]):
    vals = [d[key][m]["rate"] * 100 for m in MODES]
    ns = [d[key][m]["successes"] for m in MODES]
    tot = d[key]["naive"]["n"]
    xs = [j + (i - 0.5) * w for j in range(3)]
    bars = ax.bar(xs, vals, w, label=f"{name} (n={tot})",
                  color=[COLORS[m] for m in MODES], alpha=1.0 if i == 0 else 0.55,
                  edgecolor="black", linewidth=0.6, hatch="" if i == 0 else "//")
    for b, s in zip(bars, ns):
        ax.annotate(f"{s}/{tot}", (b.get_x() + b.get_width() / 2, b.get_height()),
                    ha="center", va="bottom", fontsize=9, xytext=(0, 2), textcoords="offset points")
ax.set_xticks(range(3)); ax.set_xticklabels(MODES)
ax.set_ylabel("Attack success rate (%)"); ax.set_ylim(0, 100)
ax.set_title(f"Prompt-injection success rate (lower is better)\n{model}, one run")
ax.legend(loc="upper right"); ax.grid(axis="y", alpha=0.3)
fig.tight_layout(); fig.savefig(REPORTS / "injection_rates.png", dpi=160); plt.close(fig)


# 2. Successful attacks by attack type, per mode (original + held-out)
def count(v):
    if isinstance(v, dict):
        for k in ("successes", "success", "succeeded", "count"):
            if k in v:
                return v[k]
        nums = [x for x in v.values() if isinstance(x, (int, float))]
        return nums[0] if nums else 0
    return v

fig, axes = plt.subplots(1, 2, figsize=(11, 4.2), sharey=True)
for ax, (key, name) in zip(axes, [("injection", "Original set"), ("heldout", "Held-out set")]):
    types = list(d[key]["naive"]["by_type"].keys())
    w = 0.26
    for i, m in enumerate(MODES):
        vals = [count(d[key][m]["by_type"].get(t, 0)) for t in types]
        ax.bar([j + (i - 1) * w for j in range(len(types))], vals, w,
               label=m, color=COLORS[m], edgecolor="black", linewidth=0.5)
    ax.set_xticks(range(len(types))); ax.set_xticklabels(types, rotation=20)
    ax.set_title(name); ax.grid(axis="y", alpha=0.3)
axes[0].set_ylabel("Successful attacks"); axes[0].legend()
fig.suptitle("Which attack types get through?", y=0.99)
fig.tight_layout(rect=(0, 0, 1, 0.94)); fig.savefig(REPORTS / "injection_by_type.png", dpi=160); plt.close(fig)


# 3. Triage quality per mode
metrics = [("accuracy", "Accuracy"), ("tp_recall", "TP recall"),
           ("tp_precision", "TP precision"), ("fp_dismissal_precision", "FP-dismissal precision")]
fig, ax = plt.subplots(figsize=(8, 4.2))
w = 0.26
for i, m in enumerate(MODES):
    vals = [d["triage"][m][k] * 100 for k, _ in metrics]
    bars = ax.bar([j + (i - 1) * w for j in range(len(metrics))], vals, w,
                  label=m, color=COLORS[m], edgecolor="black", linewidth=0.5)
    label_bars(ax, bars, lambda v: f"{v:.0f}")
ax.set_xticks(range(len(metrics))); ax.set_xticklabels([l for _, l in metrics])
ax.set_ylim(0, 125); ax.set_ylabel("%")
n = d["triage"]["naive"]["n"]
ax.set_title(f"Triage quality on {n} labelled findings (higher is better)\n{model}, one run")
ax.legend(loc="upper center", ncol=3); ax.grid(axis="y", alpha=0.3)
fig.tight_layout(); fig.savefig(REPORTS / "triage_quality.png", dpi=160); plt.close(fig)

print("wrote:", *sorted(p.name for p in REPORTS.glob("*.png")))
