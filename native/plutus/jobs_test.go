package main

import (
	"math"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
)

// endlessRun is a V1 script that never ends, under this budget.
func endlessRun(t *testing.T, budget int64) jobRun {
	v := loadVectors(t)
	return jobRun{
		Release: release171, Language: 1, ProtocolMajor: 10, CPU: budget, Memory: budget,
		Program:   flat(t, `(program 1.0.0 [ (lam x [ x x ]) (lam x [ x x ]) ])`),
		Arguments: array(t), Costs: costArray(t, v.CostModels["1"]),
	}
}

func start(t *testing.T, full uint64, runs ...jobRun) uint64 {
	t.Helper()
	batch, err := cbor.Marshal(runs)
	if err != nil {
		t.Fatal(err)
	}
	id := startJob(batch, full)
	if id == 0 {
		t.Fatal("not queued")
	}
	return id
}

// A job gives the verdicts of its scripts in order, and stops when they take too much.
func TestJobRunsScriptsUpToItsBound(t *testing.T) {
	v := loadVectors(t)
	c := v.find(t, "BI-consByteString-arg0-255-V3")
	r := v.request(t, c)
	exact := jobRun{
		Release: release171, Language: 3, ProtocolMajor: 11, CPU: r.budget.Cpu, Memory: r.budget.Mem,
		Program: r.program, Arguments: r.arguments, Costs: r.costs,
	}
	runs := []jobRun{exact, endlessRun(t, 1_000_000)}
	id := start(t, 16, runs...)
	defer endJob(id)
	if got := pollJob(id, true); got != jobDone {
		t.Fatalf("state %d", got)
	}
	first, _ := jobResult(id, 0)
	second, ok := jobResult(id, 1)
	if first != evaluate(r) || !ok || second.status != statusBudgetExhausted {
		t.Fatalf("verdicts %+v %+v", first, second)
	}
	endless := make([]jobRun, 3)
	for i := range endless {
		endless[i] = endlessRun(t, 1_000_000)
	}
	over := start(t, 2, endless...)
	defer endJob(over)
	if got := pollJob(over, true); got != jobOver {
		t.Fatalf("state %d past the bound", got)
	}
}

// Ending a job stops its script, so that the workers take the next jobs at once.
func TestEndedJobStops(t *testing.T) {
	long := endlessRun(t, math.MaxInt64)
	for range estimateWorkers {
		id := start(t, 16, long)
		time.Sleep(50 * time.Millisecond)
		if got := pollJob(id, false); got != jobRunning {
			t.Fatalf("state %d", got)
		}
		endJob(id)
		if got := pollJob(id, false); got != jobUnknown {
			t.Fatalf("state %d after the end", got)
		}
	}
	quick := start(t, 16, endlessRun(t, 1_000_000))
	defer endJob(quick)
	began := time.Now()
	pollJob(quick, true)
	if waited := time.Since(began); waited > 5*time.Second {
		t.Fatalf("waited %v for a worker", waited)
	}
}

// The queue is bounded, and an ended waiting job leaves its place at once.
func TestEndedWaitingJobFreesItsPlace(t *testing.T) {
	long := endlessRun(t, math.MaxInt64)
	var ids []uint64
	defer func() {
		for _, id := range ids {
			endJob(id)
		}
	}()
	for range estimateWorkers {
		ids = append(ids, start(t, 16, long))
	}
	for waiting := -1; waiting != 0; time.Sleep(time.Millisecond) {
		jobs.Lock()
		waiting = len(jobs.queue)
		jobs.Unlock()
	}
	for range waitingEstimates {
		ids = append(ids, start(t, 16, long))
	}
	batch, err := cbor.Marshal([]jobRun{long})
	if err != nil {
		t.Fatal(err)
	}
	if startJob(batch, 16) != 0 {
		t.Fatal("queued past the bound")
	}
	endJob(ids[len(ids)-1])
	ids = append(ids, start(t, 16, long))
}
