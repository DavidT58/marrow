# Vectors from a real cardano-node, taken from the test data of the pinned
# plutigo module (Apache-2.0, commit 60a5fad1e593ff83568aa49b89f292a8d80abbca).
# Regenerate from native/plutus after `go mod download`:
#
#   m=$(go list -m -f '{{.Dir}}' github.com/blinklabs-io/plutigo)/cek/testdata
#   jq -n --slurpfile gt <(gzip -dc $m/node_ground_truth_pv11.json.gz) \
#     --slurpfile bf <(gzip -dc $m/node_budget_failures_pv11.json.gz) \
#     -f testdata/node_pv11.jq > testdata/node_pv11.json

def lang: {"V1": 1, "V2": 2, "V3": 3}[.];
# The scripts ignore their arguments; the node passed one (V3), two, or three
# (V1/V2 spend) of them.
def args: if .lang == "V3" then 1 elif .purpose == "spend" then 3 else 2 end;
def case_($cpu; $mem): {id, language: (.lang | lang), args: args, flat, cpu: $cpu, memory: $mem};

$gt[0] as $gt | $bf[0] as $bf |
if $gt.costModels != $bf.costModels or $gt.protocolMajor != $bf.protocolMajor
then error("fixtures use different cost models") else . end |
{
  source: {
    module: "github.com/blinklabs-io/plutigo v0.13.5",
    commit: "60a5fad1e593ff83568aa49b89f292a8d80abbca",
    license: "Apache-2.0",
    files: ["cek/testdata/node_ground_truth_pv11.json.gz", "cek/testdata/node_budget_failures_pv11.json.gz"],
    groundTruth: $gt.provenance,
    budgetFailures: $bf.provenance
  },
  protocolMajor: $gt.protocolMajor,
  costModels: {"1": $gt.costModels.PlutusV1, "2": $gt.costModels.PlutusV2, "3": $gt.costModels.PlutusV3},
  cases: [
    (
      $gt.scripts[]
      | select(.id == ("BI-consByteString-arg0--1-V1", "R-int42-V2-spend", "BI-consByteString-arg0-255-V3",
          "BI-consByteString-arg0-256-V3", "AV-multiIndexArray-V3", "F-ver-1.2.0-V3"))
      # The test network's per-transaction budget, or the declared one.
      | case_(.budget.steps // 10000000000000; .budget.mem // 10000000000)
        # A program that does not decode (phase1-reject) is a script failure when evaluated.
        + if .outcome == "ok" then {status: 0, usedCpu: .exunits.steps, usedMemory: .exunits.mem}
          else {status: 2} end
    ),
    (
      $bf.cases[]
      | select(.id == ("B-droplist-exact", "B-mixv1-exact", "B-droplist-e0-startup-both",
          "B-droplist-e1-builtin-mem", "B-droplist-e9-step6x1-cpu", "B2-spend-V1-cpu-short",
          "B2-spend-V2-mem-short", "B2-div0-after-overspend", "B2-err-startup-only"))
      | case_(.budget.steps; .budget.mem)
        # An "exact" budget is consumed completely.
        + if .outcome == "ok" then {status: 0, usedCpu: .budget.steps, usedMemory: .budget.mem}
          elif .outcome == "budget" then {status: 1,
            usedCpu: (.budget.steps - .remaining.steps), usedMemory: (.budget.mem - .remaining.mem)}
          else {status: 2} end
    )
  ]
}
| if (.cases | length) != 15 then error("a selected vector is missing") else . end
