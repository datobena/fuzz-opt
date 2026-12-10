"""Which binary an online trial was executing when one of its crashes fired.

Shared by the orchestrator (phase3_online._monitor_online_trial records it on
every crash as it is found) and the post-hoc analyses
(analysis/verify_crash_signatures.py, dedup_crashes.py, cross_check_bugs.py
replay each artifact against it). It lives in lib/ rather than in
verify_crash_signatures so the orchestrator can import it with no side effects:
the analysis script edits sys.path and pulls in its CLI's dependencies at import
time. phase3_online once called ``V.live_binary`` without ever importing ``V``;
the NameError was swallowed by the provenance try/except, so live_binary was
None on EVERY optimized crash record of every campaign.

Pure path/JSON logic -- stdlib only, no config, no docker.
"""
from __future__ import annotations

import json
import os
import re
from pathlib import Path


def trial_online_dir(campaign_online: str | os.PathLike,
                     trial_name: str) -> Path:
    """This trial's own online dir, or the campaign one for legacy layouts.

    Under the per-trial-optimizer design each optimized trial has its own
    optimizer, its own swap timeline and its own iter_NN/bin snapshots at
    ``optimized/online/trials/trial_XX``. Reading the campaign-level dir there
    would resolve a crash against ANOTHER optimizer's binary -- silently, and
    producing exactly the mislabelled "does not reproduce" verdicts that the
    live_binary field exists to prevent.
    """
    m = re.search(r"trial_(\d+)", str(trial_name))
    if m:
        d = Path(campaign_online) / "trials" / f"trial_{int(m.group(1)):02d}"
        if d.is_dir():
            return d
    return Path(campaign_online)


def _swap_run_time(entry: dict) -> float | None:
    """The trial's AFL run_time at this swap, or None when the row has none.

    Per-trial rows carry ``state_at_swap``; _fuzzer_state stores fuzzer_stats
    values as strings, and records {} when it could not read the file. Legacy
    shared-binary rows nest it under ``per_trial`` keyed by a trial this
    function cannot know, so they keep the wall-clock comparison.
    """
    try:
        return float(entry["state_at_swap"]["run_time"])
    except (KeyError, TypeError, ValueError):
        return None


def live_iter(online_dir: str | os.PathLike, trial_start: float,
              crash_t: float) -> str:
    """The iteration (``iter_NN``) the swap timeline says the trial was
    executing at ``crash_t``, ``iter_00`` before its first swap -- whether or
    not that iteration's archived bin dir still exists. See live_binary."""
    online_dir = Path(online_dir)
    wall = trial_start + crash_t
    try:
        timeline = json.loads((online_dir / "swap_timeline.json").read_text())
    except (OSError, json.JSONDecodeError):
        timeline = []
    m = re.fullmatch(r"trial_(\d+)", online_dir.name)
    if m:
        tid = int(m.group(1))
        timeline = [e for e in timeline if e.get("trial_id", tid) == tid]
    live = None
    for entry in sorted(timeline, key=lambda e: e.get("ts", 0)):
        rt = _swap_run_time(entry)
        if (crash_t >= rt) if rt is not None else (entry.get("ts", 0) <= wall):
            live = entry.get("iter")
    return "iter_00" if live is None else f"iter_{int(live):02d}"


def live_binary(online_dir: str | os.PathLike, trial_start: float,
                crash_t: float,
                baseline_bin: str | os.PathLike) -> tuple[Path, str]:
    """The binary the trial was executing when a crash at ``crash_t`` fired.

    Before the first swap that is iter_00 (a copy of the baseline build); after
    swap N it is iter_NN's archived binary.

    A per-trial dir's swap_timeline.json lists EVERY trial's swaps (each row
    carries its trial_id), so only this trial's rows count. Without the filter a
    crash resolves to whatever round any trial swapped last -- often a round this
    trial rejected, whose bin dir is empty.

    Paths may be str or Path: the orchestrator builds them with os.path (str),
    and ``str / "swap_timeline.json"`` raised TypeError there -- swallowed, so
    that bug too read as "no live binary".

    ``crash_t`` is AFL's run_time, so it is compared against each swap's own
    run_time (``state_at_swap.run_time``, read from fuzzer_stats once the old
    binary had stopped) whenever the row carries one. AFL_AUTORESUME restores
    that exact value as the relaunched process's clock, so a crash at run_time
    >= it fired on the new binary. Only the old binary's last partial second
    (fuzzer_stats floors run_time) overlaps, and resolves to the new one.

    Rows without it fall back to ``wall = trial_start + crash_t``, which treats
    run_time as wall-clock and so runs EARLY by everything the run_time clock
    lost before the crash -- the logged ~20 s stop per earlier swap, and more
    (php r2 trial_02's run_time fell 60 s, 305 s, 574 s behind wall-clock at
    its three swaps). A crash in the first minutes after a swap can then
    resolve to the previous round. Never the other way round.

    A swap whose ``iter_NN/bin`` is missing also answers ``(baseline_bin,
    "iter_00")``; callers that must tell that apart use live_iter.
    """
    online_dir = Path(online_dir)
    baseline_bin = Path(baseline_bin)
    it = live_iter(online_dir, trial_start, crash_t)
    if it == "iter_00":
        return baseline_bin, "iter_00"
    d = online_dir / it / "bin"
    return (d, it) if d.is_dir() else (baseline_bin, "iter_00")


# --------------------------------------------------------------------------- #
# which sources a campaign binary was built from
# --------------------------------------------------------------------------- #
PRISTINE_SOURCES = "pristine"


def _sha256(path: Path) -> str | None:
    import hashlib  # noqa: PLC0415
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except OSError:
        return None


def _iter_outcome(iter_dir: Path) -> str | None:
    try:
        return json.loads((iter_dir / "round_provenance.json").read_text()).get("outcome")
    except (OSError, ValueError):
        return None


# The one outcome whose bin dir holds the PREVIOUS best (the candidate built
# and ran, was slower, and the old binary was put back). Every other rejected
# outcome (rejected-new-crashes, rejected-source-scope, build-failed, ...)
# leaves the candidate in the bin dir.
_PREVIOUS_BEST = ("rejected-no-speedup",)


def _diff_of_iter(iter_dir: Path):
    """The sources an iteration's bin dir was built from.

      * kept (or, legacy, deployed per the swap timeline): its cumulative diff;
      * rejected-no-speedup: the previous best -- walk back to the latest
        kept round (iter_00 = pristine);
      * any other outcome: the bin dir holds that round's CANDIDATE, built
        from its candidate diff (source_diff/candidate_cumulative.diff) when
        recorded, else unknown (None);
      * iter_00: the pristine build.
    """
    m = re.fullmatch(r"iter_(\d+)", iter_dir.name)
    if not m:
        return None
    # Rounds the swap timeline says were deployed: how a legacy round that
    # wrote no round_provenance.json is known to have been kept.
    try:
        timeline = json.loads((iter_dir.parent / "swap_timeline.json").read_text())
        deployed = {int(e["iter"]) for e in timeline if "iter" in e}
    except (OSError, ValueError, KeyError, TypeError):
        deployed = set()
    start = int(m.group(1))
    for n in range(start, -1, -1):
        d = iter_dir.parent / f"iter_{n:02d}"
        if n == 0:
            return PRISTINE_SOURCES
        outcome = _iter_outcome(d)
        if outcome == "kept" or (outcome is None and n in deployed):
            diff = d / "source_diff" / "cumulative.diff"
            return diff if diff.is_file() else None
        if n != start:
            continue              # walking back: only a kept round was the best
        if outcome is None or outcome in _PREVIOUS_BEST:
            continue
        cand = d / "source_diff" / "candidate_cumulative.diff"
        return cand if cand.is_file() else None
    return None


def build_sources(bin_dir: str | os.PathLike, fuzz_target: str | None = None):
    """The sources a campaign binary was built from:

      * PRISTINE_SOURCES for <target>/baseline/bin and an iteration's iter_00;
      * the Path of the cumulative diff (source_diff/cumulative.diff) of the
        round whose build ``.../iter_NN/bin`` holds;
      * for a final ``optimized/bin_NN`` or a legacy ``optimized/bin``, the
        round whose binary has the same bytes (needs ``fuzz_target``);
      * None when it cannot be told.
    """
    b = Path(bin_dir)
    if b.name == "bin" and b.parent.name == "baseline":
        return PRISTINE_SOURCES
    if b.name == "bin" and re.fullmatch(r"iter_\d+", b.parent.name):
        return _diff_of_iter(b.parent)
    if fuzz_target and (re.fullmatch(r"bin_\d+", b.name) or b.name == "bin") \
            and b.parent.name == "optimized":
        want = _sha256(b / fuzz_target)
        online = b.parent / "online"
        m = re.fullmatch(r"bin_(\d+)", b.name)
        roots = ([online / "trials" / f"trial_{int(m.group(1)):02d}"] if m else []) + [online]
        for root in roots:
            for it in sorted(root.glob("iter_*"), reverse=True):
                if want and _sha256(it / "bin" / fuzz_target) == want:
                    return _diff_of_iter(it)
    return None


_SOURCE_EXT = (".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx", ".inc",
               ".def", ".y", ".l", ".m", ".mm", ".rs", ".go")
_DUPLICATES: dict[str, frozenset] = {}


def tree_duplicate_basenames(tree: str | os.PathLike) -> frozenset:
    """Source-file basenames a tree holds more than once (cached per tree)."""
    key = str(tree)
    if key not in _DUPLICATES:
        seen, dup = set(), set()
        for _root, dirs, files in os.walk(key):
            dirs[:] = [x for x in dirs if not x.startswith(".")]
            for f in files:
                if f.endswith(_SOURCE_EXT):
                    (dup if f in seen else seen).add(f)
        _DUPLICATES[key] = frozenset(dup)
    return _DUPLICATES[key]


def _source_tree_of(diff_path: Path) -> Path | None:
    """The optimizer's source tree for a round's diff: the trial's
    source_root (per-trial layout) or the campaign's source_tree."""
    online_or_trial = diff_path.parent.parent.parent      # .../iter_NN/source_diff/x.diff
    for cand in (online_or_trial / "source_root", online_or_trial / "source_tree",
                 online_or_trial.parent.parent / "source_tree"):
        if cand.is_dir():
            return cand
    return None


def _project_root(tree: Path, diff_paths) -> tuple[str, Path] | None:
    """The project directory a round's diff paths are relative to, as
    (container path, host dir). The saved tree mirrors the container's /
    (``source_tree/src/yara`` = ``/src/yara``); the project is the
    directory under src/ holding the most of the diff's files."""
    best, best_n, tie = None, 0, False
    src = tree / "src"
    if not src.is_dir():
        return None
    for d in sorted(x for x in src.iterdir() if x.is_dir()):
        n = sum((d / p).is_file() for p in diff_paths)
        if n > best_n:
            best, best_n, tie = d, n, False
        elif n and n == best_n:
            tie = True
    if best is None or tie:
        return None
    return "/" + best.relative_to(tree).as_posix(), best


def source_line_map(bin_dir: str | os.PathLike, fuzz_target: str | None = None):
    """lib/crash_location.LineMap for a campaign binary (its lines -> the
    pristine lines), PRISTINE for the pristine build, None when unknown.
    With the source tree on disk it knows the project root (so a frame's
    path resolves to exactly one diff file) and the project's duplicate
    basenames (so a frame with only a basename is never placed in the wrong
    file)."""
    from lib.crash_location import PRISTINE, LineMap  # noqa: PLC0415
    src = build_sources(bin_dir, fuzz_target)
    if src == PRISTINE_SOURCES:
        return PRISTINE
    if src is None:
        return None
    try:
        text = Path(src).read_text(errors="replace")
    except OSError:
        return None
    lines = LineMap(text)
    tree = _source_tree_of(Path(src))
    found = _project_root(tree, list(lines.hunks)) if tree else None
    if found is None:
        return lines                  # root /src/<project>/ by convention
    root, project = found
    lines.root = root
    lines.tree_duplicates = set(tree_duplicate_basenames(project))
    return lines
