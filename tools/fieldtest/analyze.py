#!/usr/bin/env python3
# analyze.py LOGDIR: merges the bot logs of one scenario and checks delivery.
import json, sys, glob, os, statistics as st
d = sys.argv[1]
ev = {}
for f in sorted(glob.glob(os.path.join(d, "tc0*.jsonl"))):
    host = os.path.basename(f)[:4]
    ev[host] = [json.loads(l) for l in open(f) if l.strip()]
t0 = min(e["t"] for h in ev for e in ev[h] if e["ev"] == "start") - 2000
late = {h: sum(1 for e in ev[h] if e["ev"] == "recv" and e["sent"] < t0) for h in ev}
for h in ev: ev[h] = [e for e in ev[h] if not (e["ev"] == "recv" and e["sent"] < t0)]
def pct(a, p):
    a = sorted(a); return a[min(len(a) - 1, int(p / 100 * len(a)))] if a else float('nan')
print("scenario:", os.path.basename(d.rstrip('/')))
tot_s = tot_r = 0
issues = []
for src in sorted(ev):
    sends = {}
    for e in ev[src]:
        if e["ev"] == "send": sends.setdefault(e["to"], {})[e["seq"]] = e
    status = {}
    for e in ev[src]:
        if e["ev"] == "status": status.setdefault(e["msg"], {})[e["status"]] = e["t"]
    for dst in sorted(sends):
        s = sends[dst]
        recv = [e for e in ev.get(dst, []) if e["ev"] == "recv" and e["from"] == src]
        seqs = [e["seq"] for e in recv]
        got = set(seqs)
        lost = sorted(set(s) - got)
        dup = len(seqs) - len(got)
        bad = sum(1 for e in recv if not e["intact"] or e["to"] != dst)
        inv = sum(1 for a, b in zip(seqs, seqs[1:]) if b < a)
        lat = [e["t"] - e["sent"] for e in recv]
        dl = [status[m["msg"]]["delivered"] - m["t"] for m in s.values() if "delivered" in status.get(m["msg"], {})]
        tot_s += len(s); tot_r += len(got)
        print(f"  {src} -> {dst}: sent {len(s):4d}  received {len(got):4d}  lost {len(lost):3d}  dup {dup}  "
              f"damaged {bad}  out-of-order {inv}  | send->recv ms p50 {pct(lat,50):6.0f} p95 {pct(lat,95):6.0f} max {max(lat) if lat else 0:6.0f}"
              f"  | 'delivered' tick {len(dl):4d}, p50 {pct(dl,50):6.0f} ms")
        if lost: issues.append(f"{src}->{dst} lost seq {lost[:10]}{'...' if len(lost) > 10 else ''}")
        if bad: issues.append(f"{src}->{dst} {bad} damaged")
print("  backlog from earlier runs delivered now:", late)
print(f"  TOTAL: {tot_s} sent, {tot_r} received ({100*tot_r/max(tot_s,1):.1f}%)")
for h in sorted(ev):
    rej = sum(1 for e in ev[h] if e["ev"] == "send_result")
    errs = [e for e in ev[h] if e["ev"] in ("error", "send_error", "notice")]
    net = [e["state"] for e in ev[h] if e["ev"] == "net"]
    end = [e for e in ev[h] if e["ev"] == "end"]
    pads = {e["contact"]: e["send_left"] for e in ev[h] if e["ev"] == "pad" and e["phase"] == "start"}
    pade = {e["contact"]: e["send_left"] for e in ev[h] if e["ev"] == "pad" and e["phase"] == "end"}
    used = {c: pads[c] - pade.get(c, pads[c]) for c in pads}
    cpu = f"cpu {end[0]['cpu_user_s']+end[0]['cpu_sys_s']:.1f} s" if end else ""
    print(f"  {h}: server rejections {rej}, errors {len(errs)}, net {net}, slots used {used}, {cpu}")
    for e in errs[:5]: print("      ", e)
for i in issues: print("  ISSUE:", i)
