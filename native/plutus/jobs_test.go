package main

import (
	"math"
	"math/big"
	"os"
	"runtime"
	"testing"
	"time"

	"github.com/blinklabs-io/plutigo/data"
	"github.com/fxamacker/cbor/v2"
)

// testRun is one script of a test batch: its program and cost model become parts.
type testRun struct {
	language, protocol uint32
	cpu, memory        int64
	program, costs     []byte
	arguments          []any // []byte: a Data item; uint64: a shared part; []any: a constructor
}

// endlessRun is a V1 script that never ends, under this budget.
func endlessRun(t *testing.T, budget int64) testRun {
	v := loadVectors(t)
	return testRun{
		language: 1, protocol: 10, cpu: budget, memory: budget,
		program: flat(t, `(program 1.0.0 [ (lam x [ x x ]) (lam x [ x x ]) ])`),
		costs:   costArray(t, v.CostModels["1"]),
	}
}

// batchWith writes the batch of the shared parts, which the runs refer to by number, and of runs.
func batchWith(t *testing.T, shared [][]byte, runs ...testRun) []byte {
	t.Helper()
	var batch []byte
	parts := uint64(0)
	add := func(item any) {
		raw, err := cbor.Marshal(item)
		if err != nil {
			t.Fatal(err)
		}
		batch = append(batch, raw...)
	}
	for _, part := range shared {
		add(part)
		parts++
	}
	for _, r := range runs {
		add(r.program)
		add(r.costs)
		arguments := r.arguments
		if arguments == nil {
			arguments = []any{}
		}
		add([]any{uint32(release171), r.language, r.protocol, r.cpu, r.memory, parts, parts + 1, arguments})
		parts += 2
	}
	return batch
}

func batchOf(t *testing.T, runs ...testRun) []byte {
	t.Helper()
	return batchWith(t, nil, runs...)
}

func start(t *testing.T, full uint64, runs ...testRun) uint64 {
	t.Helper()
	id := startJob(batchOf(t, runs...), full, estimateQueue, 0)
	if id == 0 {
		t.Fatal("not queued")
	}
	return id
}

// The scripts of a pending batch run in the call that starts it when they end in time, and then
// its verdicts are kept; else a worker runs them.
func TestPendingJobRunsAQuickBatchInTheCall(t *testing.T) {
	quick := batchOf(t, endlessRun(t, 3_456_789))
	first := startJob(quick, 16, pendingQueue, 5_000)
	defer endJob(first)
	if got := pollJob(first, false); got != jobDone || jobMicros(first) != 0 {
		t.Fatalf("state %d after %d µs elsewhere", got, jobMicros(first))
	}
	again := startJob(quick, 16, pendingQueue, 0)
	defer endJob(again)
	want, _ := jobResult(first, 0)
	if got, ok := jobResult(again, 0); pollJob(again, false) != jobDone || !ok || got != want || jobMicros(again) <= 0 {
		t.Fatalf("kept verdict %+v, not %+v, of %d µs", got, want, jobMicros(again))
	}
	slow := startJob(batchOf(t, endlessRun(t, math.MaxInt64)), 16, pendingQueue, 20)
	defer endJob(slow)
	if got := pollJob(slow, false); got != jobRunning {
		t.Fatalf("state %d of a slow batch", got)
	}
}

// A block takes the verdicts of its transactions that were pending; the others run.
func TestBlockJobTakesPendingVerdicts(t *testing.T) {
	batch := batchOf(t, endlessRun(t, 4_567_890))
	pending := startJob(batch, 16, pendingQueue, 5_000)
	defer endJob(pending)
	block := startJob(batch, 16, blockQueue, 0)
	defer endJob(block)
	want, _ := jobResult(pending, 0)
	if got, ok := jobResult(block, 0); pollJob(block, false) != jobDone || !ok || got != want || want.used.Cpu == 0 {
		t.Fatalf("verdict %+v, not %+v", got, want)
	}
	other := startJob(batchOf(t, endlessRun(t, 4_567_891)), 16, blockQueue, 0)
	defer endJob(other)
	if got := pollJob(other, true); got != jobDone {
		t.Fatalf("state %d of a new batch", got)
	}
	if got, ok := jobResult(other, 0); !ok || got.status != statusBudgetExhausted {
		t.Fatalf("verdict %+v of a new batch", got)
	}
}

func TestPendingVerdictsRespectTheNextCallersBound(t *testing.T) {
	run := endlessRun(t, 1_234_567)
	raw := batchOf(t, run, run, run)
	for _, queue := range []uint32{pendingQueue, blockQueue} {
		for _, limit := range []uint64{3, 1, 3} {
			id := startJob(raw, limit, queue, inCall)
			got := pollJob(id, true)
			last, found := jobResult(id, 2)
			endJob(id)
			if limit == 1 {
				if got != jobOver || found {
					t.Fatalf("queue %d reused the third verdict past the limit: %d, %+v", queue, got, last)
				}
			} else if got != jobDone || !found || last.status != statusBudgetExhausted {
				t.Fatalf("queue %d lost the full result: %d, %+v", queue, got, last)
			}
		}
	}
}

// A job gives the verdicts of its scripts in order, and stops when they take too much.
func TestJobRunsScriptsUpToItsBound(t *testing.T) {
	v := loadVectors(t)
	c := v.find(t, "BI-consByteString-arg0-255-V3")
	r := v.request(t, c)
	arguments, ok := decodeList(r.arguments)
	if !ok {
		t.Fatal("arguments")
	}
	exact := testRun{
		language: 3, protocol: 11, cpu: r.budget.Cpu, memory: r.budget.Mem,
		program: r.program, costs: r.costs,
	}
	for _, item := range arguments {
		exact.arguments = append(exact.arguments, encoded(t, item))
	}
	runs := []testRun{exact, endlessRun(t, 1_000_000)}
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
	endless := make([]testRun, 3)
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
	for range queueLimits[estimateQueue].workers {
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
	limits := queueLimits[estimateQueue]
	for range limits.workers {
		ids = append(ids, start(t, 16, long))
	}
	for waiting := -1; waiting != 0; time.Sleep(time.Millisecond) {
		jobs.Lock()
		waiting = len(jobs.queues[estimateQueue])
		jobs.Unlock()
	}
	for range limits.waiting {
		ids = append(ids, start(t, 16, long))
	}
	if startJob(batchOf(t, long), 16, estimateQueue, 0) != 0 {
		t.Fatal("queued past the bound")
	}
	endJob(ids[len(ids)-1])
	ids = append(ids, start(t, 16, long))

	// The busy and full queue of the estimates does not delay a pending transaction.
	pending := startJob(batchOf(t, endlessRun(t, 1_000_000)), 16, pendingQueue, 0)
	defer endJob(pending)
	if got := pollWithin(pending, 5*time.Second); got != jobDone {
		t.Fatalf("state %d of the pending job", got)
	}
}

// On a small host a caller that waits for a block job runs waiting block jobs itself: every block
// worker here is busy with a script that never ends, so only the caller can run the next job.
func TestWaitingCallerRunsBlockJobs(t *testing.T) {
	defer func(helps bool) { callerHelps = helps }(callerHelps)
	callerHelps = true
	long := endlessRun(t, math.MaxInt64)
	var ids []uint64
	defer func() {
		for _, id := range ids {
			endJob(id)
		}
	}()
	for range queueLimits[blockQueue].workers {
		ids = append(ids, startJob(batchOf(t, long), 16, blockQueue, 0))
	}
	for waiting := -1; waiting != 0; time.Sleep(time.Millisecond) {
		jobs.Lock()
		waiting = len(jobs.queues[blockQueue])
		jobs.Unlock()
	}
	// A budget that no other test keeps a verdict for, which would end the job at its start.
	quick := startJob(batchOf(t, endlessRun(t, 1_000_123)), 16, blockQueue, 0)
	ids = append(ids, quick)
	done := make(chan int32, 1)
	go func() { done <- pollJob(quick, true) }()
	select {
	case got := <-done:
		if got != jobDone {
			t.Fatalf("state %d", got)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the waiting caller did not run the job")
	}
}

func pollWithin(id uint64, limit time.Duration) int32 {
	for end := time.Now().Add(limit); ; time.Sleep(time.Millisecond) {
		if got := pollJob(id, false); got != jobRunning || time.Now().After(end) {
			return got
		}
	}
}

// The runs of a job build their arguments from shared parts, and each run gives the verdict of the
// Data that its arguments describe.
func TestRunsShareThePartsOfABatch(t *testing.T) {
	v := loadVectors(t)
	run := func(redeemer int64) testRun {
		return testRun{
			language: 3, protocol: 10, cpu: 1e9, memory: 1e8,
			program: flat(t, `(program 1.1.0 (lam ctx (force [[[(force (builtin ifThenElse)) `+
				`[[(builtin equalsData) ctx] (con data (Constr 0 [I 1, I 42, Constr 1 [I 2]]))]] `+
				`(delay (con unit ()))] (delay (error))])))`),
			costs: costArray(t, v.CostModels["3"]),
			arguments: []any{[]any{uint64(0), uint64(0), encoded(t, data.NewInteger(big.NewInt(redeemer))),
				[]any{uint64(1), encoded(t, data.NewInteger(big.NewInt(2)))}}},
		}
	}
	info := encoded(t, data.NewInteger(big.NewInt(1)))
	id := startJob(batchWith(t, [][]byte{info}, run(42), run(43)), 16, estimateQueue, 0)
	defer endJob(id)
	if got := pollJob(id, true); got != jobDone {
		t.Fatalf("state %d", got)
	}
	first, _ := jobResult(id, 0)
	second, ok := jobResult(id, 1)
	if first.status != statusOK || !ok || second.status != statusScriptFailure {
		t.Fatalf("verdicts %+v %+v", first, second)
	}
}

// A program that takes more than a few milliseconds to decode runs on a worker, also when the
// quick time would allow it, and in the call when the caller asks for that.
func TestQuickBatchLeavesLargeProgramsToAWorker(t *testing.T) {
	v := loadVectors(t)
	large := testRun{
		language: 3, protocol: 10, cpu: 1e10, memory: 1e10,
		program: pairList(4<<10, false, leafUnit, countingLeaf()), costs: costArray(t, v.CostModels["3"]),
	}
	quick := startJob(batchOf(t, large), 16, pendingQueue, 5_000)
	defer endJob(quick)
	if got := pollJob(quick, false); got != jobRunning {
		t.Fatalf("state %d of a large program", got)
	}
	if got := pollJob(quick, true); got != jobDone {
		t.Fatalf("state %d", got)
	}
	want, _ := jobResult(quick, 0)
	large.cpu++
	inside := startJob(batchOf(t, large), 16, pendingQueue, inCall)
	defer endJob(inside)
	if got, ok := jobResult(inside, 0); pollJob(inside, false) != jobDone || !ok || got != want {
		t.Fatalf("verdict %+v in the call, %+v on a worker", got, want)
	}
}

// With fewer processors of Go than workers, a call into the library can wait for one of them.
func TestProcessorsLeaveRoomForTheCaller(t *testing.T) {
	if _, set := os.LookupEnv("GOMAXPROCS"); set {
		t.Skip("GOMAXPROCS is set")
	}
	workers := 0
	for _, limits := range queueLimits {
		workers += limits.workers
	}
	if got := runtime.GOMAXPROCS(0); got <= workers {
		t.Fatalf("%d processors for %d workers", got, workers)
	}
}

func encoded(t *testing.T, item data.PlutusData) []byte {
	t.Helper()
	raw, err := data.Encode(item)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
