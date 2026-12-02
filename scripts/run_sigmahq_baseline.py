import glob
import json
import re
from collections import defaultdict
from pathlib import Path

from sigma.conditions import (
    ConditionAND,
    ConditionFieldEqualsValueExpression,
    ConditionNOT,
    ConditionOR,
)
from sigma.rule import SigmaRule
from sigma.types import (
    SigmaExpansion,
    SigmaFieldReference,
    SigmaNull,
    SigmaRegularExpression,
    SigmaString,
    SpecialChars,
)

PAIRS_PATH = Path("data/curated/pairs.jsonl")
BG_PATH = Path("data/curated/background.jsonl")
OUT_PATH = Path("results/option_b_sigmahq_results.json")
SIGMA_DIR = Path("/tmp/sigma_rules")


def sigma_string_to_regex(s: SigmaString) -> re.Pattern:
    parts = []
    for part in s.s:
        if part == SpecialChars.WILDCARD_MULTI:
            parts.append(".*")
        elif part == SpecialChars.WILDCARD_SINGLE:
            parts.append(".")
        else:
            parts.append(re.escape(str(part)))
    pat = "".join(parts)
    return re.compile(f"^(?:{pat})$", re.IGNORECASE | re.DOTALL)


def compile_value(val):
    if isinstance(val, SigmaNull):
        return ("null", None)
    if isinstance(val, SigmaString):
        return ("regex", sigma_string_to_regex(val))
    if isinstance(val, SigmaRegularExpression):
        return ("regex", re.compile(str(val.regexp), re.IGNORECASE | re.DOTALL))
    if isinstance(val, SigmaFieldReference):
        return ("fieldref", val.field)
    if isinstance(val, SigmaExpansion):
        return ("any", [compile_value(v) for v in val.values])
    return ("str", str(val).lower())


def eval_compiled_val(cval, field_val_str: str, event: dict, is_missing: bool) -> bool:
    kind, arg = cval
    if kind == "null":
        return is_missing
    if is_missing:
        return False
    if kind == "regex":
        return bool(arg.search(field_val_str))
    if kind == "fieldref":
        other = event.get(arg)
        return other is not None and field_val_str.lower() == str(other).lower()
    if kind == "any":
        return any(eval_compiled_val(sub, field_val_str, event, is_missing) for sub in arg)
    return field_val_str.lower() == arg


def compile_node(node):
    if isinstance(node, ConditionAND):
        children = [compile_node(a) for a in node.args]
        return lambda ev: all(c(ev) for c in children)
    if isinstance(node, ConditionOR):
        children = [compile_node(a) for a in node.args]
        return lambda ev: any(c(ev) for c in children)
    if isinstance(node, ConditionNOT):
        child = compile_node(node.args[0])
        return lambda ev: not child(ev)
    if isinstance(node, ConditionFieldEqualsValueExpression):
        field = node.field
        cval = compile_value(node.value)

        def _check(ev):
            raw_v = ev.get(field)
            is_missing = raw_v is None or raw_v == ""
            s_v = "" if raw_v is None else str(raw_v)
            return eval_compiled_val(cval, s_v, ev, is_missing)

        return _check
    raise TypeError(f"Unsupported node: {type(node)}")


def normalize_event(raw_str: str) -> tuple[str | None, dict]:
    ev = json.loads(raw_str)
    eid = str(ev.get("EventID", ""))
    # Map Security 4688 fields to Sysmon names if needed
    if eid in ("1", "4688"):
        cat = "process_creation"
        if "Image" not in ev and "NewProcessName" in ev:
            ev["Image"] = ev["NewProcessName"]
        if "ParentImage" not in ev and "ParentProcessName" in ev:
            ev["ParentImage"] = ev["ParentProcessName"]
        if "CommandLine" not in ev and "ProcessCommandLine" in ev:
            ev["CommandLine"] = ev["ProcessCommandLine"]
    elif eid == "10":
        cat = "process_access"
    elif eid == "22":
        cat = "dns_query"
    elif eid == "4104":
        cat = "ps_script"
    else:
        cat = None
    return cat, ev


def roc_auc_from_scores(labels: list[int], scores: list[float]) -> float:
    # Exact rank-based AUC (handles ties via average rank)
    paired = sorted(zip(scores, labels), key=lambda x: x[0])
    n_pos = sum(labels)
    n_neg = len(labels) - n_pos
    if n_pos == 0 or n_neg == 0:
        return 0.5
    rank_sum_pos = 0.0
    i = 0
    n = len(paired)
    while i < n:
        j = i + 1
        while j < n and paired[j][0] == paired[i][0]:
            j += 1
        avg_rank = (i + 1 + j) / 2.0
        pos_in_tie = sum(paired[k][1] for k in range(i, j))
        rank_sum_pos += pos_in_tie * avg_rank
        i = j
    return (rank_sum_pos - n_pos * (n_pos + 1) / 2.0) / (n_pos * n_neg)


def main():
    rules_by_cat = defaultdict(list)
    total_loaded = 0
    skipped_regex = 0
    for yml_path in sorted(SIGMA_DIR.rglob("*.yml")):
        rule = SigmaRule.from_yaml(yml_path.read_text(encoding="utf-8"))
        cat = rule.logsource.category
        if cat not in ("process_creation", "process_access", "dns_query", "ps_script"):
            continue
        try:
            cond_fns = [compile_node(pc.parsed) for pc in rule.detection.parsed_condition]
        except re.error:
            skipped_regex += 1
            continue
        rules_by_cat[cat].append((rule.title, rule.level.name if rule.level else "unknown", cond_fns))
        total_loaded += 1

    print(f"Compiled {total_loaded} SigmaHQ rules (skipped {skipped_regex} PCRE-only): " + ", ".join(f"{k}={len(v)}" for k, v in sorted(rules_by_cat.items())))

    def count_matches(cat, ev):
        if cat is None or cat not in rules_by_cat:
            return 0, []
        hits = []
        for title, level, fns in rules_by_cat[cat]:
            if any(fn(ev) for fn in fns):
                hits.append(title)
        return len(hits), hits

    test_pairs = [json.loads(line) for line in PAIRS_PATH.read_text(encoding="utf-8").splitlines() if line.strip()]
    test_pairs = [p for p in test_pairs if p["split"] == "test"]

    pos_scores, neg_pair_scores = [], []
    axis_stats = defaultdict(lambda: {"n": 0, "pos_hit": 0, "neg_hit": 0})
    wins, ties = 0, 0
    top_rules = defaultdict(int)

    for p in test_pairs:
        ax = p["hard_negative_axis"]
        axis_stats[ax]["n"] += 1
        c_pos, ev_pos = normalize_event(p["raw_positive"])
        n_pos, hits_pos = count_matches(c_pos, ev_pos)
        for t in hits_pos:
            top_rules[f"pos:{t}"] += 1

        c_neg, ev_neg = normalize_event(p["raw_hard_negative"])
        n_neg, hits_neg = count_matches(c_neg, ev_neg)
        for t in hits_neg:
            top_rules[f"paired_neg:{t}"] += 1

        pos_scores.append(n_pos)
        neg_pair_scores.append(n_neg)
        if n_pos > 0:
            axis_stats[ax]["pos_hit"] += 1
        if n_neg > 0:
            axis_stats[ax]["neg_hit"] += 1
        if n_pos > n_neg:
            wins += 1
        elif n_pos == n_neg:
            ties += 1

    bg_scores = []
    bg_hits = 0
    bg_total = 0
    with BG_PATH.open("r", encoding="utf-8") as f:
        for line in f:
            if not line.strip():
                continue
            rec = json.loads(line)
            if rec["split"] != "test":
                continue
            bg_total += 1
            cat, ev = normalize_event(rec["raw_log"])
            n_hit, _ = count_matches(cat, ev)
            bg_scores.append(n_hit)
            if n_hit > 0:
                bg_hits += 1

    all_labels = [1] * len(pos_scores) + [0] * (len(neg_pair_scores) + len(bg_scores))
    all_scores = pos_scores + neg_pair_scores + bg_scores
    pooled_auc = roc_auc_from_scores(all_labels, [float(s) for s in all_scores])
    paired_auc = roc_auc_from_scores(
        [1] * len(pos_scores) + [0] * len(neg_pair_scores),
        [float(s) for s in (pos_scores + neg_pair_scores)],
    )

    pos_flagged = sum(1 for s in pos_scores if s > 0)
    pair_neg_flagged = sum(1 for s in neg_pair_scores if s > 0)
    total_neg = len(neg_pair_scores) + bg_total
    total_neg_flagged = pair_neg_flagged + bg_hits

    out = {
        "rules_compiled": total_loaded,
        "rules_by_category": {k: len(v) for k, v in sorted(rules_by_cat.items())},
        "test_positives": len(pos_scores),
        "test_paired_negatives": len(neg_pair_scores),
        "test_background": bg_total,
        "pooled_auc_by_rule_count": round(pooled_auc, 6),
        "paired_auc_by_rule_count": round(paired_auc, 6),
        "pair_wins": wins,
        "pair_ties": ties,
        "pair_losses": len(test_pairs) - wins - ties,
        "any_rule_match_operating_point": {
            "flagged_pos": pos_flagged,
            "rule_recall": round(pos_flagged / len(pos_scores), 6),
            "flagged_paired_neg": pair_neg_flagged,
            "flagged_bg": bg_hits,
            "flagged_total_neg": total_neg_flagged,
            "test_flag_rate_pct": round(100.0 * total_neg_flagged / total_neg, 6),
        },
        "by_axis": {
            ax: {
                "n": st["n"],
                "pos_hit": st["pos_hit"],
                "pos_recall": round(st["pos_hit"] / st["n"], 6),
                "neg_hit": st["neg_hit"],
            }
            for ax, st in sorted(axis_stats.items())
        },
        "top_matched_rules": sorted(top_rules.items(), key=lambda kv: -kv[1])[:20],
    }
    OUT_PATH.write_text(json.dumps(out, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(out, indent=2))


if __name__ == "__main__":
    main()
