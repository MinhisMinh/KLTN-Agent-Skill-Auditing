from __future__ import annotations

from collections import Counter
from pathlib import Path
from typing import Any


def create_module_a_figures(
    output_dir: Path,
    contingency_rows: list[dict[str, Any]],
    cluster_rows: list[dict[str, Any]],
    labels: tuple[str, ...],
) -> list[str]:
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    figure_dir = output_dir / "figures"
    figure_dir.mkdir(parents=True, exist_ok=True)
    generated: list[str] = []

    sources = [row["source"] for row in contingency_rows]
    matrix = [[row[label] for label in labels] for row in contingency_rows]
    fig, ax = plt.subplots(figsize=(9, max(4, 0.55 * len(sources))))
    image = ax.imshow(matrix, aspect="auto", cmap="Blues")
    ax.set_xticks(range(len(labels)), labels=labels, rotation=25, ha="right")
    ax.set_yticks(range(len(sources)), labels=sources)
    ax.set_xlabel("Benchmark judgment")
    ax.set_ylabel("Source")
    ax.set_title("Source × judgment case counts")
    for row_index, row in enumerate(matrix):
        for column_index, value in enumerate(row):
            ax.text(column_index, row_index, str(value), ha="center", va="center", fontsize=8)
    fig.colorbar(image, ax=ax, label="Cases")
    fig.tight_layout()
    path = figure_dir / "source_judgment_heatmap.png"
    fig.savefig(path, dpi=180)
    plt.close(fig)
    generated.append(str(path))

    sizes = Counter(int(row["cluster_size"]) for row in cluster_rows)
    visible = Counter()
    for size, count in sizes.items():
        visible[str(size) if size <= 10 else "11+"] += count
    keys = [str(value) for value in range(1, 11) if str(value) in visible]
    if "11+" in visible:
        keys.append("11+")
    fig, ax = plt.subplots(figsize=(8, 4.5))
    ax.bar(keys, [visible[key] for key in keys])
    ax.set_yscale("log")
    ax.set_xlabel("Cases per connected component")
    ax.set_ylabel("Cluster count (log scale)")
    ax.set_title("Leakage-cluster size distribution")
    fig.tight_layout()
    path = figure_dir / "duplicate_cluster_sizes.png"
    fig.savefig(path, dpi=180)
    plt.close(fig)
    generated.append(str(path))
    return generated


def create_module_b_figure(
    output_dir: Path,
    analysis_rows: list[dict[str, Any]],
    labels: tuple[str, ...],
) -> str:
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    figure_dir = output_dir / "figures"
    figure_dir.mkdir(parents=True, exist_ok=True)
    rows = [
        row for row in analysis_rows
        if row["signal_scope"] == "category" and row["stratum_type"] == "judgment"
    ]
    categories = sorted({str(row["signal_id"]) for row in rows})
    lookup = {
        (str(row["signal_id"]), str(row["stratum_value"])): row["case_prevalence_eligible"]
        for row in rows
    }
    width = 0.8 / len(labels)
    x_positions = list(range(len(categories)))
    fig, ax = plt.subplots(figsize=(max(10, 0.8 * len(categories)), 5.5))
    for index, label in enumerate(labels):
        offset = (index - (len(labels) - 1) / 2) * width
        values = [lookup.get((category, label)) for category in categories]
        ax.bar(
            [x + offset for x in x_positions],
            [100 * value if value is not None else 0 for value in values],
            width=width,
            label=label,
        )
    ax.set_xticks(x_positions, categories, rotation=45, ha="right")
    ax.set_ylabel("Eligible cases with ≥1 finding (%)")
    ax.set_xlabel("Static finding category")
    ax.set_title("Static indicator prevalence by benchmark judgment")
    ax.legend(title="Judgment")
    fig.tight_layout()
    path = figure_dir / "security_prevalence_by_judgment.png"
    fig.savefig(path, dpi=180)
    plt.close(fig)
    return str(path)


def create_module_c_d_figures(
    output_dir: Path,
    cases: list[dict[str, Any]],
    cooccurrence_rows: list[dict[str, Any]],
    labels: tuple[str, ...],
) -> list[str]:
    import matplotlib

    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    figure_dir = output_dir / "figures"
    figure_dir.mkdir(parents=True, exist_ok=True)
    generated: list[str] = []

    fig, axes = plt.subplots(1, 2, figsize=(12, 5))
    for axis, metric, title in zip(
        axes,
        ("total_tokens", "root_skill_md_tokens"),
        ("Total case tokens", "Root SKILL.md tokens"),
    ):
        values = [
            [int(row[metric]) for row in cases if row.get("judgment") == label and row.get(metric) is not None]
            for label in labels
        ]
        axis.boxplot(values, labels=labels, showfliers=False)
        axis.set_yscale("log")
        axis.set_ylabel("Offline lexical tokens (log scale)")
        axis.set_title(title)
        axis.tick_params(axis="x", rotation=20)
    fig.suptitle("Token proxy distributions by benchmark judgment")
    fig.tight_layout()
    path = figure_dir / "token_distribution_by_judgment.png"
    fig.savefig(path, dpi=180)
    plt.close(fig)
    generated.append(str(path))

    risk_labels = sorted(
        {str(row["label_a"]) for row in cooccurrence_rows}
        | {str(row["label_b"]) for row in cooccurrence_rows}
    )
    counts = {
        (str(row["label_a"]), str(row["label_b"])): int(row["cooccurring_case_count"])
        for row in cooccurrence_rows
    }
    matrix = []
    for label_a in risk_labels:
        matrix.append([
            counts.get((min(label_a, label_b), max(label_a, label_b)), 0)
            if label_a != label_b else 0
            for label_b in risk_labels
        ])
    fig, ax = plt.subplots(figsize=(8, 7))
    image = ax.imshow(matrix, cmap="Purples", aspect="equal")
    ax.set_xticks(range(len(risk_labels)), labels=risk_labels, rotation=45, ha="right")
    ax.set_yticks(range(len(risk_labels)), labels=risk_labels)
    ax.set_xlabel("Risk label")
    ax.set_ylabel("Risk label")
    ax.set_title("Risk-label case co-occurrence")
    for row_index, row in enumerate(matrix):
        for column_index, value in enumerate(row):
            if row_index != column_index:
                ax.text(column_index, row_index, str(value), ha="center", va="center", fontsize=7)
    fig.colorbar(image, ax=ax, label="Cases")
    fig.tight_layout()
    path = figure_dir / "risk_label_cooccurrence.png"
    fig.savefig(path, dpi=180)
    plt.close(fig)
    generated.append(str(path))
    return generated

