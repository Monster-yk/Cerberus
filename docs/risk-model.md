# Risk model

`internal/risk` scores each finding 0–100 and explains the score. The goal
is ordering ("what first?"), not an absolute probability.

## Per finding

Points are added and the total is clamped to 0–100:

| Factor | Points | Why |
|---|---|---|
| Severity | critical 80, high 60, medium 35, low 15, info 3 | the scanner's assessment of impact |
| KEV | +20 | exploited in the wild beats any theoretical score |
| EPSS | +15 × probability | likelihood of exploitation in the next 30 days |
| Reachable | +10 | the vulnerable function is called (Phase 9) |
| Unreachable | −½ severity | imported but never called: real but far less urgent |
| Data-flow trace | +5 | a source-to-sink path raises confidence in a SAST finding |
| Secret | +10 | credentials work immediately, no exploit needed |
| `internet-facing` tag | +10 | exposure |
| `internal` tag | −10 | reduced exposure |
| `critical-asset` tag | +10 | business impact |

The API returns the breakdown (`risk.factors`) on the finding detail page.

## Aggregation

A repository or org score is `100 × (1 − Π(1 − (sᵢ/100)²))`.
Squaring makes the worst findings dominate (ten lows ≈ 20, one critical ≈ 64,
a KEV critical ≈ 90+), and the product guarantees that fixing anything never
raises the score. An average would do the opposite: fixing a low would raise
it.

## Fix first

Priority = score ÷ effort, where effort is 1 for a version bump or typosquat,
2 for rotating a secret, 3 for a code fix, 4 for a vulnerable dependency
without a fix, 5 for replacing a package over its licence. The top ten are
shown on the Risk page.

## SLAs

| Severity | Fix within |
|---|---|
| critical | 7 days |
| high | 30 days |
| medium | 90 days |
| low | 180 days |

The clock starts when the issue (repository + fingerprint) was first seen,
so re-scans don't reset it. Open findings past their date are marked
`overdue` and highlighted.

## Reports

`GET /v1/reports/findings.csv` (spreadsheet-safe: cells starting with `= + - @`
are prefixed) and `GET /v1/reports/summary.html` (static, no scripts, print to
PDF from the browser). Both take the same filters as `/v1/findings`.
