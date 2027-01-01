package main

import (
	"fmt"
	"strings"
	"testing"

	"github.com/fxamacker/cbor/v2"
)

// A job of the estimates reports what the reference says of each failed script: its error as
// Ogmios writes it, and the messages that the script and its failed builtin logged.
func TestEstimateJobReportsFailures(t *testing.T) {
	v := loadVectors(t)
	costs := costArray(t, v.CostModels["3"])
	script := func(cpu int64, body string) testRun {
		return testRun{
			language: 3, protocol: 10, cpu: cpu, memory: 10_000_000,
			program: flat(t, "(program 1.1.0 (lam ctx "+body+"))"), costs: costs,
			arguments: []any{[]byte{0x01}},
		}
	}
	const failed = "An error has occurred:\nThe machine terminated because of an error, either " +
		"from a built-in function or from an explicit use of 'error'.\nCaused by: "
	long := strings.Repeat("ab", 40)
	cases := []struct {
		run    testRun
		error  string
		traces []string
	}{
		{script(1e9, `(force [[(force (builtin trace)) (con string "x")] (delay (error))])`),
			failed + "(error)", []string{"x"}},
		{script(1e9, `[(force (builtin headList)) (con (list data) [])]`),
			failed + "[ (force (builtin headList)) (con (list data) []) ]",
			[]string{"Expected a non-empty list but got an empty one"}},
		{script(1e9, `[(builtin unIData) (con data (B #`+long+`))]`),
			failed + "[\n  (builtin unIData)\n  (con\n    data\n    (B #" + long + ")\n  )\n]",
			[]string{"Expected the I constructor but got a different one"}},
		{script(1e9, `[[(builtin divideInteger) (con integer 1)] (con integer 0)]`),
			failed + "[ [ (builtin divideInteger) (con integer 1) ] (con integer 0) ]",
			[]string{"Cannot divide by zero"}},
		{script(1e9, `(con integer 1)`),
			"The evaluation finished but the result value is not valid. Plutus V3 scripts must " +
				"return BuiltinUnit. Returning any other value is considered a failure.", []string{}},
		{script(1e9, `(con unit ())`), "", nil},
		{script(1000, `(con unit ())`), "", nil},
	}
	var runs []testRun
	for _, c := range cases {
		runs = append(runs, c.run)
	}
	id := startJob(batchOf(t, runs...), 1<<20, estimateQueue, 0)
	defer endJob(id)
	if got := pollJob(id, true); got != jobDone {
		t.Fatalf("state %d", got)
	}
	over, _ := jobResult(id, 6)
	cases[6].error = fmt.Sprintf("An error has occurred:\nThe machine terminated part way through evaluation due to "+
		"overspending the budget.\nThe budget when the machine terminated was:\n({cpu: %d\n"+
		"| mem: %d})\nNegative numbers indicate the overspent budget; note that this only indicates "+
		"the budget that was needed for the next step, not to run the program to completion.",
		1000-over.used.Cpu, 10_000_000-over.used.Mem)
	cases[6].traces = []string{}
	for i, c := range cases {
		raw := jobReport(id, uint64(i))
		if c.error == "" {
			if raw != nil {
				t.Errorf("case %d: a report of a success", i)
			}
			continue
		}
		var got report
		if err := cbor.Unmarshal(raw, &got); err != nil {
			t.Fatalf("case %d: %v", i, err)
		}
		if got.Error != c.error || fmt.Sprint(got.Traces) != fmt.Sprint(c.traces) {
			t.Errorf("case %d: %q %q", i, got.Error, got.Traces)
		}
	}
}
