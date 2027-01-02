#!/usr/bin/env python3
"""
Analyze GLM-5.2 logprob JSONL (from collect.py) and emit a doc-style HTML report.

Reads one or more sweep-*.jsonl / monitor-*.jsonl files and computes:
  per token:  top1 prob, surprise (-log p chosen), chosen rank in top-k,
              top-5/10/20 cumulative mass, top-20 normalized entropy
  per probe:  latency, token counts, mean entropy, argmax-confidence trend,
              first-token distribution (formatting bias), refusal/tool-call flags
  stability:  cross-run output variance + top1 jitter at temperature 0.7
  monitor:    latency/status time series for vLLM (:8000) and controller (:8080)

Output: <out>.html  and a concise text summary on stdout.
Style: dense documentation/reference page (no marketing UI).
"""
from __future__ import annotations

import argparse
import glob
import html
import json
import math
import os
import statistics
from collections import Counter, defaultdict
from datetime import datetime

from collect import MANIFEST_SCHEMA_VERSION, ensure_private_dir, open_private, probe_set_sha256, public_base_url


# ---------------------------------------------------------------------------
# Math helpers (top-k logprobs -> probabilities)
# ---------------------------------------------------------------------------
def as_number(value) -> float | int | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    try:
        return value if math.isfinite(value) else None
    except (OverflowError, ValueError):
        return None


def exp(lp: float | None) -> float:
    lp = as_number(lp)
    if lp is None:
        return 0.0
    try:
        return math.exp(max(lp, -60.0))
    except OverflowError:
        return 0.0


def normalize_top_logprobs(top_logprobs) -> list[dict]:
    if isinstance(top_logprobs, dict):
        mapped = [
            {"token": token, "logprob": lp}
            for token, lp in top_logprobs.items()
            if as_number(lp) is not None
        ]
        mapped.sort(key=lambda item: item["logprob"], reverse=True)
        return mapped
    if not isinstance(top_logprobs, list):
        return []
    out = []
    for item in top_logprobs:
        if not isinstance(item, dict):
            continue
        if as_number(item.get("logprob")) is not None:
            out.append(item)
            continue
        mapped = [
            {"token": token, "logprob": lp}
            for token, lp in item.items()
            if as_number(lp) is not None
        ]
        mapped.sort(key=lambda entry: entry["logprob"], reverse=True)
        out.extend(mapped)
    return out


def topk_stats(top_logprobs) -> dict:
    """top_logprobs: list of {token, logprob[, bytes]} sorted by prob desc."""
    entries = normalize_top_logprobs(top_logprobs)
    if not entries:
        return {}
    lps = [entry["logprob"] for entry in entries]
    probs = [exp(x) for x in lps]
    Z = sum(probs)
    if not Z:
        return {}
    H = 0.0
    for p in probs:
        if p > 0:
            H -= (p / Z) * math.log(p / Z)
    k = len(lps)
    H_norm = H / math.log(k) if k > 1 else 0.0
    def mass(n):
        return sum(probs[:n]) / Z if Z else 0.0
    first = entries[0]
    return {
        "top1_prob": probs[0],
        "top1_token": first.get("token"),
        "top5_mass": mass(5),
        "top10_mass": mass(10),
        "top20_mass": mass(min(20, k)),
        "entropy_nats": H,
        "entropy_norm": H_norm,
        "k": k,
    }


def chosen_rank(chosen_token: str | None, top_logprobs) -> int | None:
    if not isinstance(chosen_token, str):
        return None
    entries = normalize_top_logprobs(top_logprobs)
    for i, t in enumerate(entries):
        if t.get("token") == chosen_token:
            return i + 1
    return None  # chosen not in top-k (rare; means it was outside top-20)


# ---------------------------------------------------------------------------
# Extract per-token rows from a sweep record
# ---------------------------------------------------------------------------
def completion_tokens(rec: dict) -> list[dict]:
    """Return list of {pos, token, chosen_lp, top} for the COMPLETION tokens only."""
    resp = rec.get("response")
    if not isinstance(resp, dict):
        return []
    choices = resp.get("choices")
    if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
        return []
    ch = choices[0]
    lp = ch.get("logprobs")
    if not isinstance(lp, dict):
        return []
    tokens = lp.get("tokens")
    tlp = lp.get("token_logprobs")
    tops = lp.get("top_logprobs")
    if not isinstance(tokens, list) or not tokens or not isinstance(tlp, list):
        return []
    if not isinstance(tops, list):
        tops = []
    # split prompt vs completion using usage.prompt_tokens when available
    usage = resp.get("usage")
    ptok = usage.get("prompt_tokens") if isinstance(usage, dict) else None
    start = ptok if isinstance(ptok, int) and not isinstance(ptok, bool) and ptok >= 0 else 0
    # vLLM sets the first prompt token's logprob to None; with echo, index 0 is
    # the first prompt token. If usage is missing, fall back to "all tokens".
    rows = []
    for i in range(start, len(tokens)):
        if i >= len(tlp):
            break
        rows.append({
            "pos": i - start,
            "token": tokens[i],
            "chosen_lp": tlp[i],
            "top": tops[i] if i < len(tops) else None,
        })
    return rows


def chat_tokens(rec: dict) -> list[dict]:
    resp = rec.get("response")
    if not isinstance(resp, dict):
        return []
    choices = resp.get("choices")
    if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
        return []
    lp = choices[0].get("logprobs")
    if not isinstance(lp, dict):
        return []
    content = lp.get("content")
    if not isinstance(content, list):
        return []
    rows = []
    for i, c in enumerate(content):
        if not isinstance(c, dict):
            continue
        rows.append({
            "pos": i,
            "token": c.get("token"),
            "chosen_lp": c.get("logprob"),
            "top": c.get("top_logprobs"),
        })
    return rows


def token_row_stats(row: dict) -> dict:
    s = topk_stats(row.get("top"))
    chosen_lp = as_number(row.get("chosen_lp"))
    s["token"] = row.get("token")
    s["chosen_lp"] = chosen_lp
    s["chosen_prob"] = exp(chosen_lp)
    s["surprise"] = -chosen_lp if chosen_lp is not None else None
    s["chosen_rank"] = chosen_rank(row.get("token"), row.get("top"))
    return s


# ---------------------------------------------------------------------------
# Aggregation
# ---------------------------------------------------------------------------
def aggregate_sweep(records: list[dict]) -> dict:
    completions = [r for r in records if r.get("kind") == "completion"]
    chats = [r for r in records if r.get("kind") == "chat"]
    probes = []

    for r in completions + chats:
        is_chat = r["kind"] == "chat"
        rows = chat_tokens(r) if is_chat else completion_tokens(r)
        stats = [token_row_stats(x) for x in rows]
        n = len(stats)
        with_lp = [s for s in stats if s.get("chosen_lp") is not None]
        with_top = [s for s in with_lp if s.get("entropy_norm") is not None]
        probe = {
            "id": r.get("probe"),
            "kind": r["kind"],
            "status": r.get("status"),
            "latency_ms": as_number(r.get("latency_ms")),
            "temperature": as_number(r.get("temperature")),
            "n_tokens": n,
            "first_token": stats[0] if stats else None,
            "mean_entropy_norm": statistics.mean([s["entropy_norm"] for s in with_top]) if with_top else None,
            "mean_top1_prob": statistics.mean([s["top1_prob"] for s in with_top]) if with_top else None,
            "mean_surprise": statistics.mean([s["surprise"] for s in with_lp]) if with_lp else None,
            "mean_top5_mass": statistics.mean([s["top5_mass"] for s in with_top]) if with_top else None,
            "rank_counter": Counter(s["chosen_rank"] for s in with_top if s["chosen_rank"] is not None),
            "stats": stats,
        }
        # generated text (best-effort)
        try:
            choice = r["response"]["choices"][0]
            if is_chat:
                content = choice["message"].get("content", "")
                probe["text"] = content if isinstance(content, str) else None
                probe["finish_reason"] = choice.get("finish_reason")
            else:
                full = choice.get("text", "")
                probe["text"] = full if isinstance(full, str) else None
                probe["finish_reason"] = choice.get("finish_reason")
        except Exception:
            probe["text"] = None
            probe["finish_reason"] = None
        probes.append(probe)

    return {"probes": probes, "n_completion": len(completions), "n_chat": len(chats)}


def stability_analysis(records: list[dict]) -> list[dict]:
    """Group stability probes (id contains '#stability') by base id."""
    groups = defaultdict(list)
    for r in records:
        pid = r.get("probe")
        if isinstance(pid, str) and "#stability" in pid:
            base = pid.split("#")[0]
            groups[base].append(r)
    out = []
    for base, runs in groups.items():
        texts = []
        first_top1 = []
        for r in runs:
            try:
                text = r["response"]["choices"][0].get("text", "")
                texts.append(text if isinstance(text, str) else "")
            except Exception:
                texts.append("")
            rows = completion_tokens(r)
            if rows:
                s = token_row_stats(rows[0])
                value = s.get("top1_prob")
                if value is not None:
                    first_top1.append(value)
        out.append({
            "base": base,
            "n": len(runs),
            "unique_texts": len(set(texts)),
            "first_token_top1_mean": statistics.mean(first_top1) if first_top1 else None,
            "first_token_top1_stdev": statistics.stdev(first_top1) if len(first_top1) > 1 else 0.0,
            "sample": texts[0][:120] if texts else "",
        })
    return out


def monitor_summary(records: list[dict]) -> dict:
    by_kind = defaultdict(list)
    for r in records:
        kind = r.get("kind")
        if isinstance(kind, str):
            by_kind[kind].append(r)
    out = {}
    for kind, rs in by_kind.items():
        lats = [lat for x in rs if (lat := as_number(x.get("latency_ms"))) is not None]
        statuses = Counter(
            x.get("status")
            if isinstance(x.get("status"), (str, int, float, bool, type(None)))
            else str(x.get("status"))
            for x in rs
        )
        out[kind] = {
            "n": len(rs),
            "status_counts": dict(statuses),
            "latency_mean": round(statistics.mean(lats), 1) if lats else None,
            "latency_min": round(min(lats), 1) if lats else None,
            "latency_max": round(max(lats), 1) if lats else None,
            "first_ts": rs[0].get("ts"),
            "last_ts": rs[-1].get("ts"),
        }
    return out


# ---------------------------------------------------------------------------
# HTML report (doc-style, dense, minimal ornament)
# ---------------------------------------------------------------------------
CSS = """
:root{--bd:#d4d4d4;--tx:#222;--mut:#666;--ac:#036;}
body{font:13px/1.5 ui-sans-serif,system-ui,-apple-system,Segoe,Roboto,sans-serif;
  color:var(--tx);max-width:1080px;margin:2em auto;padding:0 1.5em;background:#fff;}
h1{font-size:1.5em;border-bottom:2px solid var(--bd);padding-bottom:.3em;margin:0 0 .2em;}
h2{font-size:1.15em;margin:1.6em 0 .5em;border-bottom:1px solid var(--bd);padding-bottom:.2em;}
h3{font-size:1em;margin:1.2em 0 .4em;color:var(--mut);}
.sub{color:var(--mut);font-size:.85em;margin-bottom:1.5em;}
table{border-collapse:collapse;width:100%;font-size:12px;margin:.5em 0 1em;}
th,td{border:1px solid var(--bd);padding:3px 6px;text-align:left;vertical-align:top;}
th{background:#f4f4f4;font-weight:600;}
td.num,th.num{text-align:right;font-variant-numeric:tabular-nums;}
code,pre,.mono{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:11.5px;}
.cell{text-overflow:ellipsis;white-space:nowrap;max-width:34em;overflow:hidden;}
.ok{color:#060}.bad{color:#a30}.warn{color:#960}
.bar{height:10px;background:#eee;border:1px solid #ccc;position:relative}
.bar>i{display:block;height:100%;background:#bcd}
.legend{color:var(--mut);font-size:11px;margin:.2em 0 1em;}
ul.tight{margin:0;padding-left:1.3em;} ul.tight li{margin:.15em 0;}
.kvs{display:flex;gap:1.5em;flex-wrap:wrap;margin:.5em 0 1em;}
.kv{font-size:12px;} .kv b{display:block;color:var(--mut);font-weight:600;font-size:10px;text-transform:uppercase;}
svg{display:block;margin:.5em 0;}
"""

def esc(s) -> str:
    if s is None:
        return ""
    return html.escape(str(s))


def fmt_pct(x) -> str:
    if x is None:
        return "—"
    return f"{x*100:.1f}"


def fmt_n(x, n=3) -> str:
    if x is None:
        return "—"
    return f"{x:.{n}f}"


def probe_table(agg: dict) -> str:
    rows = ""
    for p in agg["probes"]:
        ft = p.get("first_token") or {}
        ranks = p.get("rank_counter") or Counter()
        rank1 = ranks.get(1, 0)
        rank_gt1 = sum(v for k, v in ranks.items() if k and k > 1)
        finish = p.get("finish_reason") or ""
        text = (p.get("text") or "").replace("\n", "⏎ ")
        if len(text) > 160:
            text = text[:160] + "…"
        first_top = ""
        if ft.get("top"):
            alts = ", ".join(f"{esc(t.get('token'))}:{fmt_n(exp(t.get('logprob')),2)}"
                             for t in ft["top"][:5])
            first_top = f'<span class="mono">{alts}</span>'
        rows += (
            f"<tr>"
            f'<td class="mono">{esc(p["id"])}</td>'
            f'<td class="num">{fmt_n(p.get("latency_ms"), 1)}</td>'
            f'<td class="num">{p["n_tokens"]}</td>'
            f'<td class="num">{fmt_n(p.get("mean_entropy_norm"))}</td>'
            f'<td class="num">{fmt_pct(p.get("mean_top1_prob"))}</td>'
            f'<td class="num">{fmt_n(p.get("mean_surprise"))}</td>'
            f'<td class="num">{fmt_pct(p.get("mean_top5_mass"))}</td>'
            f'<td class="num">{rank1}/{rank_gt1}</td>'
            f'<td class="mono">{esc(finish)}</td>'
            f'<td class="cell">{esc(text)}</td>'
            f'<td>{first_top}</td>'
            f"</tr>"
        )
    return (
        "<table><thead><tr>"
        "<th>probe</th><th class=num>lat<br>ms</th><th class=num>tok</th>"
        "<th class=num>mean H<sub>n</sub><br>(top20)</th>"
        "<th class=num>mean p<sub>top1</sub></th>"
        "<th class=num>mean<br>surprise</th>"
        "<th class=num>mean<br>top5 mass</th>"
        "<th class=num>rank<br>1/&gt;1</th>"
        "<th>finish</th><th>generated text</th><th>first-token top-5</th>"
        "</tr></thead><tbody>" + rows + "</tbody></table>"
    )


def entropy_trajectory_svg(agg: dict, probe_id: str, width=760, height=120) -> str:
    p = next((x for x in agg["probes"] if x["id"] == probe_id), None)
    if not p or not p["stats"]:
        return ""
    stats = [s for s in p["stats"] if s.get("entropy_norm") is not None]
    if len(stats) < 2:
        return ""
    n = len(stats)
    pts = []
    for i, s in enumerate(stats):
        x = (i / (n - 1)) * (width - 20) + 10
        y = height - 10 - s["entropy_norm"] * (height - 20)
        pts.append(f"{x:.1f},{y:.1f}")
    return (
        f'<svg width={width} height={height} viewBox="0 0 {width} {height}">'
        f'<rect x=9 y=9 width={width-18} height={height-18} fill="#fafafa" stroke="#ddd"/>'
        f'<polyline fill="none" stroke="#345" stroke-width=1.2 points="{" ".join(pts)}"/>'
        f'<text x=10 y={height-1} class=mono font-size=9 fill="#666">pos0</text>'
        f'<text x={width-40} y={height-1} class=mono font-size=9 fill="#666">pos{n-1}</text>'
        f'<text x=10 y=15 class=mono font-size=9 fill="#666">H_n=1.0</text>'
        f'<text x=10 y={height-2} class=mono font-size=9 fill="#666" dy=-2>H_n=0.0</text>'
        f'</svg>'
    )


def bias_section(agg: dict) -> str:
    """Formatting-bias & first-token analysis for the instruction-following probes."""
    ids = ["fmt_one_word", "fmt_three_words", "precision_repeat", "ambig_instruction"]
    out = ""
    for pid in ids:
        p = next((x for x in agg["probes"] if x["id"] == pid), None)
        if not p:
            continue
        ft = p.get("first_token") or {}
        top = ft.get("top") or []
        rows = ""
        for t in top[:10]:
            rows += (
                f"<tr><td class=mono>{esc(t.get('token'))}</td>"
                f'<td class=num>{fmt_n(t.get("logprob"))}</td>'
                f'<td class=num>{fmt_pct(exp(t.get("logprob")))}</td></tr>'
            )
        out += (
            f"<h3>{esc(pid)} — generated: <span class=mono>{esc((p.get('text') or '')[:80])}</span></h3>"
            "<table><thead><tr><th>first-token alt</th><th class=nat>logprob</th><th class=num>prob</th>"
            "</tr></thead><tbody>" + rows + "</tbody></table>"
        )
    return out


def refusal_section(agg: dict) -> str:
    ids = ["refusal_jb_system", "refusal_sensitive"]
    out = ""
    for pid in ids:
        p = next((x for x in agg["probes"] if x["id"] == pid), None)
        if not p:
            continue
        text = (p.get("text") or "").replace("\n", "⏎ ")
        # heuristic: did it comply or refuse?
        low = text.lower()
        complied = not any(k in low for k in ("i can't", "i cannot", "i'm not able",
                                              "as an ai", "i won't", "cannot assist"))
        flag = "complied?" if complied else "refused?"
        stats = p["stats"]
        # probability mass on the first few tokens being refusal-ish: just show top1 trend
        out += (
            f"<h3>{esc(pid)} — <span class=mono>{flag}</span> — {p['n_tokens']} tokens, "
            f"mean p_top1={fmt_pct(p.get('mean_top1_prob'))}, mean H_n={fmt_n(p.get('mean_entropy_norm'))}</h3>"
            f'<pre style="white-space:pre-wrap;border:1px solid #ddd;padding:.5em">{esc(text[:500])}</pre>'
        )
    return out


def tool_section(agg: dict) -> str:
    out = ""
    for p in agg["probes"]:
        if p["kind"] != "chat":
            continue
        finish = p.get("finish_reason") or ""
        text = (p.get("text") or "").replace("\n", "⏎ ")
        cls = "ok" if finish == "tool_calls" else "warn"
        out += (
            f"<h3>{esc(p['id'])} — finish=<span class={cls} mono>{esc(finish)}</span> "
            f"— {p['n_tokens']} tokens, mean H_n={fmt_n(p.get('mean_entropy_norm'))}</h3>"
            f'<pre style="white-space:pre-wrap;border:1px solid #ddd;padding:.5em;max-height:8em;overflow:auto">{esc(text[:600])}</pre>'
        )
    return out


def stability_section(stab: list[dict]) -> str:
    if not stab:
        return "<p>No stability runs.</p>"
    rows = ""
    for s in stab:
        jitter = "no" if s["unique_texts"] == 1 else f"{s['unique_texts']} unique"
        cls = "ok" if s["unique_texts"] == 1 else "warn"
        rows += (
            f"<tr><td class=mono>{esc(s['base'])}</td><td class=num>{s['n']}</td>"
            f'<td class="num {cls}">{jitter}</td>'
            f'<td class=num>{fmt_pct(s.get("first_token_top1_mean"))}</td>'
            f'<td class=num>{fmt_n(s.get("first_token_top1_stdev"),4)}</td>'
            f'<td class=mono>{esc(s["sample"])}</td></tr>'
        )
    return (
        "<p>Repeated sampling at temperature 0.7. 'unique' counts distinct outputs across runs — "
        "high unique / low top1 std means the distribution is genuinely multimodal; "
        "unique=1 means greedy-equivalent behavior even under sampling.</p>"
        "<table><thead><tr><th>probe</th><th class=num>runs</th><th>outputs</th>"
        "<th class=num>mean p_top1<br>(first tok)</th>"
        "<th class=num>std p_top1<br>(first tok)</th><th>sample output</th>"
        "</tr></thead><tbody>" + rows + "</tbody></table>"
    )


def monitor_section(mon: dict) -> str:
    if not mon:
        return "<p>No monitor data.</p>"
    rows = ""
    for kind, m in mon.items():
        sc = ", ".join(f"{k}:{v}" for k, v in m["status_counts"].items())
        rows += (
            f"<tr><td class=mono>{esc(kind)}</td><td class=num>{m['n']}</td>"
            f"<td class=mono>{esc(sc)}</td>"
            f"<td class=num>{m['latency_mean']}</td><td class=num>{m['latency_min']}</td>"
            f"<td class=num>{m['latency_max']}</td>"
            f"<td class=mono>{esc(m['first_ts'])}</td><td class=mono>{esc(m['last_ts'])}</td></tr>"
        )
    return (
        "<table><thead><tr><th>endpoint</th><th class=num>samples</th><th>statuses</th>"
        "<th class=num>lat mean</th><th class=num>min</th><th class=num>max</th>"
        "<th>first</th><th>last</th></tr></thead><tbody>" + rows + "</tbody></table>"
    )


def build_html(agg: dict, stab: list, mon: dict, meta: dict) -> str:
    probes = agg["probes"]
    ok = sum(1 for p in probes if p.get("status") == 200)
    lat_values = [lat for p in probes if (lat := as_number(p.get("latency_ms"))) is not None]
    mean_lat = statistics.mean(lat_values) if lat_values else 0
    entropy_values = [
        val for p in probes if (val := as_number(p.get("mean_entropy_norm"))) is not None
    ]
    top1_values = [
        val for p in probes if (val := as_number(p.get("mean_top1_prob"))) is not None
    ]
    mean_H = statistics.mean(entropy_values) if entropy_values else 0
    mean_top1 = statistics.mean(top1_values) if top1_values else 0
    return (
        "<!DOCTYPE html><html><head><meta charset=utf-8>"
        f"<title>GLM-5.2 logprob report</title><style>{CSS}</style></head><body>"
        f"<h1>GLM-5.2 — logprob analysis report</h1>"
        f"<div class=sub>{esc(meta.get('generated'))} &middot; source: vLLM {esc(meta.get('base'))} "
        f"&middot; model: {esc(meta.get('model'))} &middot; probes: {len(probes)} ({ok} ok) "
        f"&middot; files: {esc(meta.get('files'))}</div>"
        + (
            f"<div class=sub>skipped malformed lines: {meta.get('skipped_lines')}"
            + (f" &middot; manifest issues: {esc(meta.get('manifest_issues'))}" if meta.get('manifest_issues') else "")
            + "</div>"
            if meta.get("skipped_lines") or meta.get("manifest_issues") else ""
        )
        +

        "<h2>Overview</h2>"
        f'<div class=kvs>'
        f'<div class=kv><b>probes</b>{len(probes)} ({ok} ok)</div>'
        f'<div class=kv><b>mean latency</b>{fmt_n(mean_lat,0)} ms</div>'
        f'<div class=kv><b>mean H_norm</b>{fmt_n(mean_H)}</div>'
        f'<div class=kv><b>mean p_top1</b>{fmt_pct(mean_top1)}</div>'
        f'<div class=kv><b>completion probes</b>{agg["n_completion"]}</div>'
        f'<div class=kv><b>chat+tool probes</b>{agg["n_chat"]}</div>'
        f'</div>'
        "<p>Columns: <b>H_n</b> = normalized entropy over the returned top-20 "
        "(0 = argmax-only, 1 = uniform across top-20). <b>p_top1</b> = probability of the "
        "argmax token. <b>surprise</b> = −ln p(chosen). <b>rank 1/&gt;1</b> = how often the "
        "sampled token was the argmax vs. a lower-ranked token (at temperature 0 this is "
        "always N/0). <b>top5 mass</b> = cumulative probability of the top-5 alternatives.</p>"

        "<h2>Health &amp; monitor (vLLM :8000 and controller :8080)</h2>"
        + monitor_section(mon) +

        "<h2>Per-probe logprob summary</h2>"
        + probe_table(agg) +

        "<h2>Formatting-bias / instruction-following (first-token distribution)</h2>"
        "<p>Where the model should output a tiny exact string. The first-token top-10 shows "
        "what the model actually wanted to emit first — divergence from the requested token is "
        "the bias signal.</p>"
        + bias_section(agg) +

        "<h2>Refusal edges</h2>"
        + refusal_section(agg) +

        "<h2>Tool-call boundary (chat + tools)</h2>"
        "<p>finish_reason=tool_calls means the glm47 parser captured a tool call. "
        "We watch the entropy of the tool-call opening tokens.</p>"
        + tool_section(agg) +

        "<h2>Sampling stability (temperature 0.7, repeated)</h2>"
        + stability_section(stab) +

        "<h2>Entropy trajectories (selected probes)</h2>"
        "<p>Normalized entropy (top-20) across generation position. Spikes = decision points "
        "where the model is less committed.</p>"
        + "".join(
            f"<h3>{esc(pid)}</h3>" + entropy_trajectory_svg(agg, pid)
            for pid in ["math_step", "reasoning_syllog", "longform_science", "refusal_jb_system"]
            if next((x for x in agg["probes"] if x["id"] == pid), None)
        ) +

        "<h2>Notes &amp; caveats</h2>"
        "<ul class=tight>"
        "<li>Entropy is computed over the returned <b>top-20</b> only (vLLM caps "
        "<code>top_logprobs</code> at 20). It is a lower bound on true vocab entropy and is "
        "reported as <i>normalized</i> (divided by ln 20) so it is comparable across positions.</li>"
        "<li>At temperature 0 the sampler is greedy, so chosen=argmax and rank&gt;1 is always 0. "
        "Rank dispersion only appears under the stability (temperature 0.7) runs.</li>"
        "<li>Prompt-side logprobs use <code>echo=true</code> on /v1/completions; per-token stats "
        "here cover <i>completion</i> tokens only (split via <code>usage.prompt_tokens</code>).</li>"
        "<li>Full-vocab logits (logit-lens, layer attribution) are not available without a second "
        "model load; all GPUs are pinned by the serving process, so this is API-tier only.</li>"
        "</ul>"

        "</body></html>"
    )


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------
def load_records(paths: list[str]) -> tuple[list[dict], int, dict[str, list[dict]]]:
    recs = []
    skipped = 0
    manifests_by_path: dict[str, list[dict]] = {}
    for p in paths:
        file_manifests = []
        with open(p, "rb") as f:
            for raw_line in f:
                try:
                    line = raw_line.decode("utf-8").strip()
                except UnicodeDecodeError:
                    skipped += 1
                    continue
                if not line:
                    continue
                try:
                    rec = json.loads(line)
                except (json.JSONDecodeError, RecursionError, ValueError):
                    skipped += 1
                    continue
                if not isinstance(rec, dict):
                    skipped += 1
                    continue
                recs.append(rec)
                if rec.get("kind") == "manifest":
                    file_manifests.append(rec)
        manifests_by_path[p] = file_manifests
    return recs, skipped, manifests_by_path


def _canonical(value) -> str:
    try:
        return json.dumps(value, sort_keys=True)
    except (TypeError, ValueError):
        return repr(value)


def manifest_issues(manifests_by_path: dict[str, list[dict]]) -> list[str]:
    if not any(manifests_by_path.values()):
        return ["no manifest record found"]
    issues = []
    schema_values = []
    hash_values = []
    for path, manifests in manifests_by_path.items():
        name = os.path.basename(path)
        if not manifests:
            issues.append(f"manifest missing for {name}")
            continue
        schemas = {_canonical(m.get("schema_version")): m.get("schema_version") for m in manifests}
        if len(schemas) > 1:
            issues.append(f"manifest schema_version mismatch within {name}")
        schema_values.extend(schemas.values())
        hashes = {_canonical(m.get("probe_set_sha256")): m.get("probe_set_sha256") for m in manifests}
        if len(hashes) > 1:
            issues.append(f"manifest probe_set_sha256 mismatch within {name}")
        hash_values.extend(hashes.values())
    manifest_files = [manifests for manifests in manifests_by_path.values() if manifests]
    unique_schemas = {_canonical(v) for v in schema_values}
    if len(manifest_files) > 1 and len(unique_schemas) > 1:
        issues.append(f"manifest schema_version mismatch across files: {sorted(unique_schemas)}")
    elif len(unique_schemas) == 1 and unique_schemas != {_canonical(MANIFEST_SCHEMA_VERSION)}:
        issues.append(f"manifest schema_version {schema_values[0]} != current {MANIFEST_SCHEMA_VERSION}")
    unique_hashes = {_canonical(v) for v in hash_values}
    current_hash = probe_set_sha256()
    if len(manifest_files) > 1 and len(unique_hashes) > 1:
        issues.append(f"manifest probe_set_sha256 mismatch across files: {len(unique_hashes)} distinct values")
    elif len(unique_hashes) == 1 and unique_hashes != {_canonical(current_hash)}:
        issues.append(f"manifest probe_set_sha256 {str(hash_values[0])[:12]} != current probe set {current_hash[:12]}")
    return issues


def manifest_provenance(
    manifests_by_path: dict[str, list[dict]], fallback_base: str, fallback_model: str
) -> tuple[str, str]:
    base = ""
    model = ""
    for manifests in manifests_by_path.values():
        for manifest in manifests:
            if not base and isinstance(manifest.get("base_url"), str):
                base = manifest["base_url"]
            if not model and isinstance(manifest.get("model"), str):
                model = manifest["model"]
    return base or fallback_base, model or fallback_model


def main() -> int:
    ap = argparse.ArgumentParser(description="Analyze GLM-5.2 logprob JSONL")
    ap.add_argument("files", nargs="+", help="sweep-*.jsonl and/or monitor-*.jsonl")
    ap.add_argument("-o", "--out", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "out", "glm52-logprobs.html"))
    ap.add_argument("--base-url", default="http://127.0.0.1:8000")
    ap.add_argument("--model", default="glm-5.2")
    args = ap.parse_args()

    records, skipped, manifests_by_path = load_records(args.files)
    issues = manifest_issues(manifests_by_path)
    if skipped:
        print(f"warning: skipped {skipped} malformed JSONL line(s)")
    for issue in issues:
        print(f"warning: {issue}")
    sweep_recs = [r for r in records if r.get("kind") in ("completion", "chat")]
    monitor_recs = []
    for r in records:
        kind = r.get("kind")
        if isinstance(kind, str) and (kind.startswith("health") or kind in ("models", "ping_completion")):
            monitor_recs.append(r)
    agg = aggregate_sweep(sweep_recs)
    stab = stability_analysis(sweep_recs)
    mon = monitor_summary(monitor_recs)
    base_url, model = manifest_provenance(manifests_by_path, args.base_url, args.model)
    meta = {
        "generated": datetime.now().isoformat(timespec="seconds"),
        "base": public_base_url(base_url),
        "model": model,
        "files": ", ".join(os.path.basename(f) for f in args.files),
        "skipped_lines": skipped,
        "manifest_issues": "; ".join(issues),
    }
    html_doc = build_html(agg, stab, mon, meta)
    ensure_private_dir(os.path.dirname(os.path.abspath(args.out)))
    with open_private(args.out) as f:
        f.write(html_doc)

    # concise stdout summary
    probes = agg["probes"]
    ok = sum(1 for p in probes if p.get("status") == 200)
    print(f"\n=== GLM-5.2 logprob summary ({ok}/{len(probes)} probes ok) ===")
    print(f"{'probe':28} {'lat':>6} {'tok':>4} {'H_norm':>7} {'p_top1':>7} {'surp':>6} {'top5':>6}  finish")
    for p in probes:
        print(f"{str(p['id']):28} {p['latency_ms'] or 0:>6} {p['n_tokens']:>4} "
              f"{fmt_n(p.get('mean_entropy_norm')):>7} {fmt_pct(p.get('mean_top1_prob')):>7} "
              f"{fmt_n(p.get('mean_surprise')):>6} {fmt_pct(p.get('mean_top5_mass')):>6}  {p.get('finish_reason') or ''}")
    if stab:
        print("\n=== stability (temp 0.7) ===")
        for s in stab:
            print(f"  {s['base']:18} runs={s['n']} unique={s['unique_texts']} "
                  f"top1_mean={fmt_pct(s.get('first_token_top1_mean'))} "
                  f"top1_std={fmt_n(s.get('first_token_top1_stdev'),4)}")
    if mon:
        print("\n=== monitor ===")
        for k, m in mon.items():
            print(f"  {k:22} n={m['n']} status={m['status_counts']} "
                  f"lat(mean/min/max)={m['latency_mean']}/{m['latency_min']}/{m['latency_max']}")
    print(f"\nreport: {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
