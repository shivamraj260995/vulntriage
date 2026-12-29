# vulntriage

A lightweight, hybrid vulnerability triage CLI that separates **deterministic risk scoring** from **optional local AI summarization**. It deduplicates prior-release findings, filters out-of-SBOM noise, and ranks CVEs using CVSS, CISA KEV, EPSS, and reachability—producing a reproducible, auditable `report.json`. An optional local LLM (`qwen2.5:3b` via Ollama) drafts plain-English triage summaries, paired with a regex grounding check to catch hallucinated or missing CVE IDs.

**Run it (deterministic only):**
`python triage_ai.py --prev samples\prev_c.csv --curr samples\curr_c.csv --feeds samples\feeds_c.json --rules samples\rules_c.json --json-out report_c.json`

**Run it with local AI summary (requires Ollama + `qwen2.5:3b`):**
`python triage_ai.py --prev samples\prev_c.csv --curr samples\curr_c.csv --feeds samples\feeds_c.json --rules samples\rules_c.json --json-out report_c.json --ai-summary --model qwen2.5:3b`

📄 **White Paper:** [Read the full architecture & evaluation write-up (`Hybrid Deterministic Vulnerability Triage White Paper.pdf`)](./Hybrid%20Deterministic%20Vulnerability%20Triage%20White%20Paper.pdf)

