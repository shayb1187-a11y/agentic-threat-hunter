"""An estate prevalence baseline: path prevalence measured over a whole capture.

Why this exists
---------------
The environment model is built from the telemetry it is handed. For a real case that is
the case's slice, and a slice is often one host: every image then runs on "1 of 1
hosts", the median path share is 100%, and rarity is not measurable
(:meth:`ath.environment.model.ImagePathPrevalence.measurable`). The capture the slice
was cut from usually holds the rest of the estate -- the other hosts of the same lab,
the rest of the recording -- which is exactly the base rate an analyst would compare
against.

A baseline is that comparison, stored compactly: the three things path prevalence reads,
measured over every process-create row of the whole capture of one source.

* ``image_paths`` -- :class:`~ath.environment.model.ImagePathProfile` per
  :func:`~ath.environment.model.image_path_key`: hosts, runs, companies, first/last
  seen and recent reach;
* ``path_prevalence`` -- :class:`~ath.environment.model.ImagePathPrevalence`: hosts per
  profile-neutral path and the median path share;
* ``process_hosts`` -- the denominator both are relative to.

They are computed by the model's own functions, not re-implemented, so a baseline
restored over the telemetry it was built from reproduces the model's fields exactly
(a test holds that). Hosts are stored once and referenced by index.

What it replaces, and what it does not
--------------------------------------
:func:`apply_baseline` swaps exactly those three fields into an environment built from
the slice and records the swap in :attr:`EnvironmentModel.prevalence_basis`. Everything
else -- hosts, identities, channels, the per-name process profiles, the observation
window -- stays the slice's. Detection is untouched: rules run on the slice, so a sealed
incident re-derives identically with or without a baseline.
"""

from __future__ import annotations

import json
from dataclasses import replace
from typing import Any

import pandas as pd

from ath.environment.model import (
    EnvironmentModel,
    ImagePathPrevalence,
    ImagePathProfile,
    WindowedPrevalence,
    _profile_image_paths,
    _recent_boundary,
    image_path_prevalence,
)

BASELINE_VERSION = "estate-baseline-v1"
SLICE_BASIS = "slice"
BASELINE_BASIS = "estate-baseline"


def _iso(stamp: Any) -> str | None:
    return None if stamp is None or pd.isna(stamp) else pd.Timestamp(stamp).isoformat()


def _stamp(text: str | None) -> pd.Timestamp | None:
    return None if text is None else pd.Timestamp(text)


def build_baseline(processes: pd.DataFrame, *, source_id: str, inputs: list[dict] | None = None) -> dict:
    """The compact baseline of one source's whole capture (its process-create rows).

    Args:
        processes: Every process row of the capture, all hosts, the whole recording.
        source_id: The source the baseline belongs to.
        inputs: What was loaded to build it (kinds and counts; no paths), for the record.
    """
    image_paths = _profile_image_paths(processes)
    prevalence = image_path_prevalence(processes)
    process_hosts = int(processes["device"].nunique()) if not processes.empty else 0
    hosts = sorted({h for p in image_paths.values() for h in p.hosts}
                   | {h for hs in prevalence.hosts_by_path.values() for h in hs}
                   | {str(d) for d in processes.get("device", []) if isinstance(d, str) and d})
    index = {host: position for position, host in enumerate(hosts)}
    window = None
    if not processes.empty:
        start, end = processes["timestamp"].min(), processes["timestamp"].max()
        window = {"start": _iso(start), "end": _iso(end), "recent_start": _iso(_recent_boundary(start, end))}
    return {
        "version": BASELINE_VERSION,
        "source_id": source_id,
        "inputs": list(inputs or []),
        "process_rows": int(len(processes)),
        "process_hosts": process_hosts,
        "hosts": hosts,
        "window": window,
        "image_paths": {
            key: {"path": p.path, "hosts": [index[h] for h in p.hosts], "executions": p.executions,
                  "companies": list(p.companies), "overall_hosts": p.windowed.overall_hosts,
                  "recent_hosts": p.windowed.recent_hosts, "first_seen": _iso(p.windowed.first_seen),
                  "last_seen": _iso(p.windowed.last_seen)}
            for key, p in sorted(image_paths.items())},
        "path_prevalence": {
            "host_count": prevalence.host_count,
            "median_fraction": prevalence.median_fraction,
            "hosts_by_path": {path: sorted(index[h] for h in hs)
                              for path, hs in sorted(prevalence.hosts_by_path.items())},
        },
    }


def baseline_bytes(baseline: dict) -> bytes:
    """The canonical file form; its SHA-256 is what a bundle seals."""
    return (json.dumps(baseline, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")


def validate_baseline(baseline: dict) -> None:
    if not isinstance(baseline, dict) or baseline.get("version") != BASELINE_VERSION:
        raise ValueError(f"not an {BASELINE_VERSION} baseline")
    count = len(baseline["hosts"])
    for entry in baseline["image_paths"].values():
        if any(not 0 <= i < count for i in entry["hosts"]):
            raise ValueError("baseline image path names a host index outside its host list")
    for hosts in baseline["path_prevalence"]["hosts_by_path"].values():
        if any(not 0 <= i < count for i in hosts):
            raise ValueError("baseline path prevalence names a host index outside its host list")


def restore(baseline: dict) -> tuple[dict[str, ImagePathProfile], ImagePathPrevalence, int]:
    """``(image_paths, path_prevalence, process_hosts)`` as the model would have built them."""
    validate_baseline(baseline)
    hosts = baseline["hosts"]
    window = baseline["window"] or {}
    start, end = _stamp(window.get("start")), _stamp(window.get("end"))
    recent = _stamp(window.get("recent_start"))
    window_hours = (end - start).total_seconds() / 3600.0 if start is not None else 0.0
    recent_hours = (end - recent).total_seconds() / 3600.0 if recent is not None else 0.0
    image_paths = {
        key: ImagePathProfile(
            path=entry["path"], hosts=tuple(hosts[i] for i in entry["hosts"]),
            executions=int(entry["executions"]), companies=tuple(entry["companies"]),
            windowed=WindowedPrevalence(
                overall_hosts=int(entry["overall_hosts"]), recent_hosts=int(entry["recent_hosts"]),
                first_seen=_stamp(entry["first_seen"]), last_seen=_stamp(entry["last_seen"]),
                window_hours=window_hours, recent_hours=recent_hours))
        for key, entry in baseline["image_paths"].items()}
    measured = baseline["path_prevalence"]
    prevalence = ImagePathPrevalence(
        host_count=int(measured["host_count"]),
        hosts_by_path={path: frozenset(hosts[i] for i in idx) for path, idx in measured["hosts_by_path"].items()},
        median_fraction=float(measured["median_fraction"]))
    return image_paths, prevalence, int(baseline["process_hosts"])


def apply_baseline(environment: EnvironmentModel, baseline: dict | None) -> EnvironmentModel:
    """The slice's environment with path prevalence taken from ``baseline``.

    ``None`` returns the environment unchanged (basis ``slice``), so a bundle without
    baselines prepares exactly as before.
    """
    if baseline is None:
        return environment
    image_paths, prevalence, process_hosts = restore(baseline)
    return replace(environment, image_paths=image_paths, path_prevalence=prevalence,
                   process_hosts=process_hosts,
                   prevalence_basis=f"{BASELINE_BASIS}:{baseline['source_id']}")


def alias_baseline(baseline: dict, rewrite) -> dict:
    """``baseline`` with every host name and path passed through ``rewrite`` (an aliaser).

    Path keys are re-derived from the rewritten text the way the model derives them from
    an aliased slice (profile-neutral keys lower-cased, image-path keys case-folded), so a
    lookup from an aliased row still lands on its entry. Keys that collide after
    rewriting are merged, never overwritten.
    """
    hosts = [rewrite(h) for h in baseline["hosts"]]
    merged_hosts = sorted(set(hosts))
    index = {h: i for i, h in enumerate(merged_hosts)}
    remap = [index[h] for h in hosts]

    image_paths: dict[str, dict] = {}
    for key, entry in baseline["image_paths"].items():
        new_key = rewrite(key).casefold()
        moved = {**entry, "path": rewrite(entry["path"]), "hosts": sorted({remap[i] for i in entry["hosts"]})}
        if new_key in image_paths:
            raise ValueError(f"aliasing merged two baseline image paths into {new_key!r}; "
                             "a host or user name is part of a path, and merging would change counts")
        image_paths[new_key] = moved
    by_path: dict[str, set[int]] = {}
    for path, idx in baseline["path_prevalence"]["hosts_by_path"].items():
        by_path.setdefault(rewrite(path).lower(), set()).update(remap[i] for i in idx)
    if len(by_path) != len(baseline["path_prevalence"]["hosts_by_path"]):
        raise ValueError("aliasing merged two baseline prevalence paths; counts would change")
    return {**baseline, "hosts": merged_hosts,
            "image_paths": dict(sorted(image_paths.items())),
            "path_prevalence": {**baseline["path_prevalence"],
                                "hosts_by_path": {p: sorted(i) for p, i in sorted(by_path.items())}}}
