"""Synthetic afl-timer output (tools/afl_timer/afl-timer.c's format) for tests."""
from __future__ import annotations


ORDER_SEED = "0x5eed5eed5eed5eed"


def timer_output(times, statuses=None, *, names=None, end=True, end_count=None,
                 noise=True, version="++4.21a", exec_timeout_ms=1000,
                 start_ns=2_000_000, kill_ns=500_000, order_seed=ORDER_SEED,
                 orders=None) -> str:
    """``times[b][p][i]``: ns of input i in pass p of build b; ``statuses`` the
    same shape of "O"/"C"/"T" (default all "O"). ``end=False`` drops the end
    line, ``end_count`` overrides its record count. ``noise`` puts AFL++
    messages in front, as the real stream has them.

    The layout is the real timer's: within a pass the builds run in
    alternating order (even passes b0 first, odd passes b1 first), each on its
    own fork server (S lines: a set-up start per build, then one per build
    per pass, ``start_ns`` / ``kill_ns`` each), and each pass has an input
    order (O lines; ``orders[p]``, default the IDs rotated by p) under the
    base seed ``order_seed``, the input set's hash (M lines)."""
    n_builds, n_passes, n_inputs = len(times), len(times[0]), len(times[0][0])
    st = statuses or [[["O"] * n_inputs for _ in range(n_passes)] for _ in range(n_builds)]
    names = names or [f"id_{i:06d}" for i in range(n_inputs)]
    out = []
    if noise:
        out += ["\x1b[1;92m[+] \x1b[0mPersistent mode binary detected.\x1b[0m",
                "\x1b[1;94m[*] \x1b[0mSpinning up the fork server...\x1b[0m", ""]
    out += [f"M\tversion\t{version}", f"M\tbuilds\t{n_builds}",
            f"M\tpasses\t{n_passes}", f"M\tinputs\t{n_inputs}",
            f"M\texec_timeout_ms\t{exec_timeout_ms}", "M\tprofiler\t0",
            "M\tfsrv_per_pass\t1", "M\torder\tshuffled",
            f"M\tinput_hash\t{order_seed}", f"M\torder_seed\t{order_seed}",
            "M\torder_seed_from\tinputs"]
    for b in range(n_builds):
        out.append(f"M\tbuild\t{b}\t/b/{b}/t\tpersistent=1\tmap_size=50752"
                   "\tshmem_fuzz=1\tfutex=0\tuses_asan=1")
    out += [f"I\t{i}\t10\t{n}" for i, n in enumerate(names)]
    for p in range(n_passes):
        ids = (orders[p] if orders else
               [(i + p) % n_inputs for i in range(n_inputs)])
        out.append(f"O\t{p}\t" + ",".join(str(i) for i in ids))

    def order(p):
        return list(range(n_builds))[::-1] if p % 2 else list(range(n_builds))

    n_rec = 0
    for p in range(n_passes):
        for b in range(n_builds):
            for i in range(n_inputs):
                out.append(f"R\t{p}\t{b}\t{i}\t{st[b][p][i]}\t{times[b][p][i]}")
                n_rec += 1
    for p in range(n_passes):
        for b in order(p):
            ok = [t for t, s in zip(times[b][p], st[b][p]) if s == "O"]
            out.append(f"P\t{p}\t{b}\t{len(ok)}\t{st[b][p].count('C')}\t"
                       f"{st[b][p].count('T')}\t0\t{sum(ok)}\t{sum(times[b][p])}\t0\t1")
    pid = 100
    for b in range(n_builds):
        out.append(f"S\t-1\t{b}\t{pid}\t{start_ns}\t{kill_ns}")
        pid += 1
    for p in range(n_passes):
        for b in order(p):
            out.append(f"S\t{p}\t{b}\t{pid}\t{start_ns}\t{kill_ns}")
            pid += 1
    out += [f"A\t{b}\t0\t0" for b in range(n_builds)]
    if end:
        out.append(f"E\t{n_rec if end_count is None else end_count}")
    return "\n".join(out) + "\n"
