import argparse
import csv
import json
import os
import urllib.error
import urllib.request

REACH_WEIGHT = {
    "loaded_exposed": 1.0,
    "loaded_internal": 0.5,
    "not_loaded": 0.1,
}


def read_scan(path):
    with open(path, newline="", encoding="utf-8-sig") as f:
        reader = csv.DictReader(f)
        if reader.fieldnames:
            reader.fieldnames = [h.strip() for h in reader.fieldnames]
        return [
            {k: (v.strip() if isinstance(v, str) else v) for k, v in row.items() if k}
            for row in reader
        ]


def label(score):
    if score >= 70:
        return "FIX NOW"
    if score >= 40:
        return "NEXT RELEASE"
    return "MONITOR"


def triage(prev_path, curr_path, feeds_path, rules_path):
    prev = {r["cve"]: r for r in read_scan(prev_path)}
    curr = read_scan(curr_path)

    with open(feeds_path, encoding="utf-8-sig") as f:
        feeds = json.load(f)
    with open(rules_path, encoding="utf-8-sig") as f:
        rules = json.load(f)

    epss = feeds.get("epss", {})
    kev = set(feeds.get("kev", []))
    sbom = set(rules.get("sbom", []))
    reach = rules.get("reachability", {})

    known, cleared, ranked = [], [], []

    for r in curr:
        cve = r["cve"]
        component = r["component"]
        if cve in prev:
            known.append((cve, prev[cve].get("status", "known")))
            continue
        if component not in sbom:
            cleared.append((cve, "component not shipped in product"))
            continue

        cvss = float(r["cvss"])
        e = float(epss.get(cve, 0.0))
        in_kev = cve in kev
        rw = REACH_WEIGHT.get(reach.get(component, "loaded_internal"), 0.5)

        base = (cvss / 10) * 40 + 30 + (20 if in_kev else 0)
        score = round(base * (0.3 + 0.7 * rw), 1)

        ranked.append({
            "cve": cve,
            "component": component,
            "score": score,
            "label": label(score),
            "cvss": cvss,
            "epss": e,
            "kev": in_kev,
            "reachability": reach.get(component, "unknown"),
        })

    ranked.sort(key=lambda x: x["score"], reverse=True)
    return known, cleared, ranked


def summarize_with_ollama(payload, model="qwen2.5:3b", host="http://localhost:11434"):
    prompt = (
        "You are a security triage assistant. Summarize ONLY the JSON below in 4-6 concise bullets: "
        "which CVE to fix first and why, why any high-EPSS/KEV item was deprioritized, "
        "and one concrete verification step. Do not invent CVEs or scores.\n\n"
        + json.dumps(payload, indent=2)
    )
    req = urllib.request.Request(
        f"{host.rstrip('/')}/api/generate",
        data=json.dumps({"model": model, "prompt": prompt, "stream": False}).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=60) as resp:
        data = json.loads(resp.read().decode("utf-8"))
        return data.get("response", "").strip()


def main():
    parser = argparse.ArgumentParser(description="Deterministic vulnerability triage + optional LLM summary.")
    parser.add_argument("--prev", default="samples/previous_release.csv")
    parser.add_argument("--curr", default="samples/current_release.csv")
    parser.add_argument("--feeds", default="samples/public_feeds_sample.json")
    parser.add_argument("--rules", default="samples/product_rules.json")
    parser.add_argument("--json-out", help="Optional path to save JSON report")
    parser.add_argument("--ai-summary", action="store_true", help="Generate summary via local Ollama")
    parser.add_argument("--model", default=os.environ.get("OLLAMA_MODEL", "qwen2.5:3b"))
    args = parser.parse_args()

    known, cleared, ranked = triage(args.prev, args.curr, args.feeds, args.rules)

    print("TRIAGE REPORT")
    print("Already known from last release (auto-cleared):", len(known))
    for c, s in known:
        print(" ", c, "->", s)

    print("Not applicable (auto-cleared):", len(cleared))
    for c, why in cleared:
        print(" ", c, "->", why)

    print("New findings to review, highest risk first:")
    for r in ranked:
        print(
            " %-16s %-9s score %5.1f %-12s KEV=%s EPSS=%.2f reach=%s"
            % (r["cve"], r["component"], r["score"], r["label"], r["kev"], r["epss"], r["reachability"])
        )

    report = {
        "known": [{"cve": c, "status": s} for c, s in known],
        "cleared": [{"cve": c, "reason": why} for c, why in cleared],
        "ranked": ranked,
    }

    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2)
        print(f"\nSaved JSON report to {args.json_out}")

    if args.ai_summary:
        print("\nAI TRIAGE SUMMARY (Ollama)")
        try:
            print(summarize_with_ollama(report, model=args.model))
        except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as exc:
            print(f"Could not reach Ollama ({exc}). Scoring still succeeded.")


if __name__ == "__main__":
    main()
