"""Load Kubernetes manifests from files or folders into plain dicts."""
from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path
from typing import Iterable

import yaml

WORKLOAD_KINDS = {"Pod", "Deployment", "StatefulSet", "DaemonSet", "ReplicaSet", "Job", "CronJob"}


def iter_yaml_files(paths: Iterable[str | Path]) -> list[Path]:
    files: list[Path] = []
    for p in paths:
        p = Path(p)
        if p.is_dir():
            files.extend(sorted(x for x in p.rglob("*") if x.suffix in {".yaml", ".yml"}))
        elif p.is_file():
            files.append(p)
    return files


def helm_template(chart: Path) -> str:
    """Render a chart with its default values (argv list, no shell, no cluster access)."""
    out = subprocess.run(["helm", "template", "securenetes-scan", str(chart)],
                         capture_output=True, text=True, timeout=120, check=False)
    if out.returncode != 0:
        raise RuntimeError(out.stderr.strip()[:300])
    return out.stdout


# Callable(chart_dir) -> rendered YAML. None = use `helm` if it is on PATH.
CHART_RENDERER = None


def _chart_dirs(paths: Iterable[str | Path]) -> list[Path]:
    charts = []
    for p in map(Path, paths):
        if p.is_dir():
            charts.extend(sorted(c.parent for c in p.rglob("Chart.yaml")))
        elif p.name == "Chart.yaml":
            charts.append(p.parent)
    return charts


def _render_charts(charts: list[Path]) -> tuple[list[dict], set[Path]]:
    renderer = CHART_RENDERER or (helm_template if shutil.which("helm") else None)
    if not renderer:
        if charts:
            print(f"securenetes: SOLUTION: install helm to scan {len(charts)} Helm chart(s) "
                  f"({', '.join(c.name for c in charts[:3])}); their templates were skipped.", file=sys.stderr)
        return [], set()
    docs, done = [], set()
    for chart in charts:
        try:
            raw = list(yaml.safe_load_all(renderer(chart)))
        except (RuntimeError, yaml.YAMLError, subprocess.TimeoutExpired) as exc:
            print(f"securenetes: could not render chart {chart}: {exc}", file=sys.stderr)
            continue
        done.add(chart.resolve())
        for doc in raw:
            if isinstance(doc, dict) and isinstance(doc.get("kind"), str):
                doc["_source"] = f"{chart}/(helm template)"
                docs.append(doc)
    return docs, done


def load_docs(paths: Iterable[str | Path]) -> list[dict]:
    """Return every Kubernetes object found. `List` kinds are flattened.

    Each doc gets a private `_source` key (file path) used in reports.
    """
    paths = list(paths)
    docs, rendered = _render_charts(_chart_dirs(paths))
    for f in iter_yaml_files(paths):
        if any(chart in f.resolve().parents for chart in rendered):
            continue  # already scanned as rendered output
        try:
            with f.open("rb") as fh:   # bytes: PyYAML detects UTF-8/UTF-16 from the BOM (Windows editors)
                raw = list(yaml.safe_load_all(fh))
        except (yaml.YAMLError, UnicodeDecodeError) as exc:
            # One broken file (e.g. an unrendered Helm template) must not hide holes in the rest.
            print(f"securenetes: skipped {f}: not valid YAML ({exc.__class__.__name__})", file=sys.stderr)
            continue
        for doc in raw:
            if not isinstance(doc, dict) or not isinstance(doc.get("kind"), str):
                continue
            items = doc.get("items") if doc["kind"].endswith("List") else [doc]
            for item in items or []:
                if isinstance(item, dict) and isinstance(item.get("kind"), str):
                    item["_source"] = str(f)
                    docs.append(item)
    return docs


def ref(doc: dict) -> str:
    """Stable id like `Deployment/default/web`."""
    meta = doc.get("metadata") or {}
    ns = meta.get("namespace", "default")
    if doc.get("kind") in {"ClusterRole", "ClusterRoleBinding", "Namespace", "Node"}:
        ns = "_cluster"
    return f"{doc.get('kind')}/{ns}/{meta.get('name', '?')}"


def namespace(doc: dict) -> str:
    return (doc.get("metadata") or {}).get("namespace", "default")


def pod_spec(doc: dict) -> dict | None:
    """Return the (mutable) pod spec of a workload, or None."""
    kind = doc.get("kind")
    if kind not in WORKLOAD_KINDS:
        return None
    spec = doc.get("spec") or {}
    if kind == "Pod":
        return spec
    if kind == "CronJob":
        spec = ((spec.get("jobTemplate") or {}).get("spec") or {})
    return ((spec.get("template") or {}).get("spec")) or None


def pod_labels(doc: dict) -> dict:
    kind = doc.get("kind")
    if kind == "Pod":
        return (doc.get("metadata") or {}).get("labels") or {}
    spec = doc.get("spec") or {}
    if kind == "CronJob":
        spec = ((spec.get("jobTemplate") or {}).get("spec") or {})
    return (((spec.get("template") or {}).get("metadata") or {}).get("labels")) or {}


def containers(spec: dict) -> list[dict]:
    """Containers then initContainers; anything that is not a mapping (a broken or templated entry) is ignored."""
    out = []
    for key in ("containers", "initContainers"):
        v = spec.get(key)
        if isinstance(v, list):
            out.extend(c for c in v if isinstance(c, dict))
    return out
