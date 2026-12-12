# SAST Accuracy Benchmarking

## Python SQLite flow regression baseline

Run `python -m unittest tests.test_python_sql_flow -v` to score the frozen
development cases by file, line, and column. All findings counted here are
CWE-89. The original scan at `c606d0a` produced two true positives and three
false positives at high confidence. The flow-sensitive implementation produces
two true positives, zero false positives, and zero false negatives at high
confidence on those cases. Both versions flag one case with an unresolved
query source for review. The case has no positive or negative accuracy label.

The flow model covers statically identified SQLite connections and cursors,
assignments, conditionals, connection context managers, and bounded calls to
resolved top-level helpers. It tracks the SQL text separately from values
passed as bound parameters. Unsupported control flow can produce a review
signal. The development cases measure regressions within this scope. Claims
about population accuracy require independent, representative held-out data.

The scorecard reports alert volume, the number of scored cases that received
alerts, and precision for findings with SARIF result severity `critical`.
Add an optional `severity` column to the expected-results CSV to measure
recall for cases labeled `critical`. Rates without a denominator are reported
as unavailable.

This document explains how to measure `secdiagram`'s detection accuracy against
public SAST benchmarks, how to read the numbers honestly, and how to publish
reproducible scorecards that give security teams confidence in the tool.

The goal is not a marketing headline. It is a repeatable measurement you can
re-run after every rule change, and a scorecard that shows where the analyzer is
strong and where it still needs work.

---

## 1. What "accuracy" means here

A benchmark pairs deliberately vulnerable and deliberately safe programs with a
ground-truth answer key. For each test case the analyzer either reports the
expected weakness or it does not, producing four counts:

| | Vulnerable code | Safe code |
| :--- | :---: | :---: |
| **Reported** | True Positive (TP) | False Positive (FP) |
| **Not reported** | False Negative (FN) | True Negative (TN) |

From those counts:

| Metric | Formula | Question it answers |
| :--- | :--- | :--- |
| True Positive Rate (TPR / recall) | `TP / (TP + FN)` | Of the real bugs, how many did we catch? |
| False Positive Rate (FPR) | `FP / (FP + TN)` | Of the safe cases, how often did we cry wolf? |
| Precision | `TP / (TP + FP)` | Of everything we reported, how much was real? |
| F1 | `2·P·R / (P + R)` | Balance of precision and recall. |
| **Youden J** | `TPR − FPR` | The OWASP Benchmark score. |

A tool that flags every line gets `TPR = 1` but also `FPR = 1`, so `J = 0`. A
tool that flags nothing also scores `J = 0`. This cancellation is why Youden J,
not recall alone, is the headline number.

> Always report FPR alongside recall. A recall figure without its false-positive
> rate is half a subtraction and is not a result.

Qualitative reading (on synthetic benchmarks — see §6):

| Youden J | Interpretation |
| :--- | :--- |
| `< 0` | Worse than guessing. |
| `0.0 – 0.2` | Weak. |
| `0.2 – 0.5` | Moderate. |
| `0.5 – 0.7` | Good. |
| `> 0.7` | Strong for this benchmark. |

---

## 2. Benchmark datasets

Use more than one. The OWASP suites give comparable, industry-recognized
numbers; the other corpora cover languages and real-world code the OWASP suites
do not.

| Dataset | Language(s) | Cases | Ground truth | Why use it |
| :--- | :--- | :---: | :--- | :--- |
| [OWASP Benchmark for Python v0.1](https://github.com/OWASP-Benchmark/BenchmarkPython) | Python | 1,230 | `expectedresults-0.1.csv` | Official Python suite; `secdiagram`'s primary language. |
| [OWASP Benchmark for Java v1.2](https://github.com/OWASP-Benchmark/BenchmarkJava) | Java | 2,740 | `expectedresults-1.2.csv` | The de-facto SAST benchmark. |
| [NIST Juliet via SARD](https://samate.nist.gov/SARD/) (suite 110 C#, 111 Java) | C#, Java | 28,942 / 28,881 | Per-CWE `bad/good` variants | Breadth over 105+ CWEs; good FP controls. |
| [SecBench.js](https://github.com/cristianstaicu/SecBench.js) | JS / TS | 600 | Sink locations + fixed versions | Real npm CVEs; taint/ReDoS relevance. |
| [OpenSSF CVE Benchmark](https://github.com/ossf-cve-benchmark/ossf-cve-benchmark) | JS / TS | 200+ | Reproducible CVEs | Real-world JS/TS. |
| [lawmight/sast-benchmark](https://github.com/lawmight/sast-benchmark) | Go, Rust, Bash | 256 (Go) | CSV answer key | OWASP-style suite for Go/Rust. |
| [PSAbench](https://github.com/xjzzzxx/PSAbench) | PHP | per-CWE | Synthetic + real | PHP coverage. |

Always **pin the corpus commit** you scanned; these projects evolve.

> **Licensing and hygiene:** OWASP BenchmarkPython is GPL-3.0. Fetch it into a
> temporary directory at a pinned commit for scoring; do not vendor it into this
> repository. Record the commit hash in the published provenance.

---

## 3. Scoring harness

`scripts/benchmark_sast.py` is stdlib-only, offline, deterministic, and never
executes or imports the scanned code. It consumes a SARIF 2.1.0 report (written
by `secdiagram --format sarif`) plus an OWASP-style expected-results CSV.

### Matching rule

Following the reference OWASP scorers:

1. A test case is identified by its **file stem** (e.g. `BenchmarkTest00001.py` →
   `BenchmarkTest00001`).
2. The case is **detected** when at least one finding on that file carries the
   **expected CWE**.
3. Findings whose CWE does not match the case's expected category, findings with
   no CWE metadata, and findings on files outside the answer key are **unmapped**:
   counted and reported, but **excluded** from TP/FP so they cannot inflate the
   score.

### Usage

```bash
python scripts/benchmark_sast.py \
  --sarif out/security.sarif \
  --expected expectedresults-0.1.csv \
  --benchmark-name "OWASP Benchmark for Python" \
  --benchmark-version v0.1 \
  --language python \
  --out-dir benchmarks/scorecards/owasp-python-0.1
```

Options:

| Flag | Purpose |
| :--- | :--- |
| `--out-dir DIR` | Write `scorecard.json` and `scorecard.md`. |
| `--json-out` / `--markdown-out` | Explicit output paths. |
| `--min-youden X` | Exit `1` if Youden J is below `X` — use in CI as a regression gate. |
| `--tool-version` | Override the recorded tool version. |
| `--quiet` | Suppress the Markdown on stdout. |

The JSON scorecard is stable (sorted keys, no timestamps) so it can be committed
and diffed. The Markdown scorecard is publishable as-is.

---

## 4. End-to-end reproduction (OWASP Benchmark for Python)

```bash
# 1. Fetch the corpus at a known commit (kept outside this repo; GPL-3.0)
git clone https://github.com/OWASP-Benchmark/BenchmarkPython.git /tmp/BenchmarkPython
git -C /tmp/BenchmarkPython rev-parse HEAD        # record this hash

# 2. Scan the test code (static only, offline, no cache)
python secdiagram.py \
  --dir /tmp/BenchmarkPython/testcode \
  --out /tmp/owasp-py \
  --format sarif \
  --offline --no-cache

# 3. Score against the official answer key
python scripts/benchmark_sast.py \
  --sarif /tmp/owasp-py/security.sarif \
  --expected /tmp/BenchmarkPython/expectedresults-0.1.csv \
  --benchmark-name "OWASP Benchmark for Python" \
  --benchmark-version v0.1 \
  --language python \
  --out-dir benchmarks/scorecards/owasp-python-0.1
```

For Java, point `--dir` at `src/main/java/org/owasp/benchmark/testcode` and use
`expectedresults-1.2.csv` with the Java release.

---

## 5. Publishing a scorecard

Commit scorecards under `benchmarks/scorecards/<benchmark>/`:

```
benchmarks/
  scorecards/
    owasp-python-0.1/
      scorecard.json
      scorecard.md
      PROVENANCE.md
```

`PROVENANCE.md` must record, for reproducibility:

- corpus name **and commit hash**;
- `secdiagram` version **and** commit hash (`git rev-parse HEAD`);
- operating system and Python version;
- the exact `secdiagram` and `benchmark_sast.py` command lines;
- the date of the run.

Run the same corpus twice and confirm identical `scorecard.json` hashes before
publishing — determinism is a property worth demonstrating, not asserting.

### Reporting checklist for credibility

- [ ] Tool name, version, and commit.
- [ ] Corpus name, version, and commit.
- [ ] Per-CWE / per-category table, not only the headline.
- [ ] TPR **and** FPR (and precision).
- [ ] Unmapped-finding counts.
- [ ] Threats to validity and known gaps (§6).
- [ ] Reproduction commands.

---

## 6. Threats to validity and honest limits

- **Synthetic code.** OWASP Benchmark cases are small, generated, and simpler
  than production code. A good score here is a *floor*, not a certificate. Pair
  it with SecBench.js / OpenSSF CVE Benchmark / RealVuln for real-world code.
- **Python suite is preliminary.** OWASP Benchmark for Python is v0.1; the
  category balance and coverage are still maturing.
- **Coverage gaps, not just correctness.** Some Python categories (e.g. XPath
  injection CWE-643, weak randomness CWE-330, unsafe deserialization CWE-502,
  XXE CWE-611) may be entirely outside `secdiagram`'s current rule set. A zero in
  a category you care about is a roadmap item, not a scoring bug.
- **File-stem matching.** The OWASP convention scores per test-case file, not per
  line. A correct finding at an unexpected line still counts; a finding that
  lands on a copied helper file may not.
- **Rule → CWE mapping.** SARIF rules must carry an accurate CWE (via
  `properties.cwe` or `external/cwe/cwe-N` tags). Mislabeled rules are scored as
  unmapped, which is intentional — fix the metadata, don't game the scorer.
- **Overfitting.** Do not tune rules to benchmark test names or shapes. Optimize
  the underlying source/sink/sanitizer model; otherwise the number stops meaning
  anything on real code.

---

## 7. Using this in CI

Run a benchmark subset as a regression gate so a rule change cannot silently
lower accuracy:

```bash
python scripts/benchmark_sast.py \
  --sarif out/security.sarif \
  --expected expectedresults-0.1.csv \
  --benchmark-name "OWASP Benchmark for Python" \
  --benchmark-version v0.1 \
  --min-youden 0.30 \
  --quiet
```

Pick the threshold from a committed baseline scorecard, not from aspiration.
Raise it only after measured improvement. Store the full scorecard as a build
artifact for trend tracking.

---

## 8. Realistic vulnerable applications

For realism and manual review — not precise Youden scoring, since they usually
ship documentation rather than a machine-readable answer key:

| Language | Application |
| :--- | :--- |
| Python | PyGoat, vulnpy, DVPWA |
| JS / TS | OWASP Juice Shop, NodeGoat, DVNA |
| Java | OWASP WebGoat, OWASP VulnerableApp |
| C# | WebGoat.NET |
| PHP | DVWA, bWAPP |
| Go | go-test-bench |
| IaC | TerraGoat |

Registry: [OWASP Vulnerable Web Applications Directory](https://vwad.owasp.org).

> These applications are intentionally insecure. Run any that execute code in an
> isolated container or VM. `secdiagram` only performs static analysis, but never
> expose a deliberately vulnerable service to an untrusted network.

---

## 9. A note on responsible reporting

A benchmark you would only cite if it flattered you is not a measurement. Publish
the per-category table, including weak categories, and let readers re-run the
commands themselves. The value of this harness is that it makes improvement
measurable and regressions visible — that is what earns industry confidence.
