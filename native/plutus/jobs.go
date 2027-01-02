package main

import (
	"context"
	"crypto/sha256"
	"math"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/blinklabs-io/plutigo/data"
	"github.com/fxamacker/cbor/v2"
)

// A job runs scripts on a worker goroutine, so that the loop of the caller stays free. The
// caller polls it and ends it. Each queue has its own workers: a flood of estimates does not
// delay the scripts of pending transactions. On a small host a caller that waits for a block job
// runs waiting block jobs itself (callerHelps).

const (
	estimateQueue uint32 = 0
	pendingQueue  uint32 = 1
	blockQueue    uint32 = 2
)

var queueLimits = [...]struct{ workers, waiting int }{
	estimateQueue: {workers: 2, waiting: 32},
	pendingQueue:  {workers: 2, waiting: 256},
	// The ledger applies the blocks meanwhile, on a processor of its own.
	blockQueue: {workers: min(max(runtime.GOMAXPROCS(0)-1, 1), 8), waiting: 256},
}

// A call into this library takes a free processor of Go. With one for each worker and two more,
// the caller does not wait while all the workers run. Fewer processors than workers save no work.
func init() {
	workers := 0
	for _, limits := range queueLimits {
		workers += limits.workers
	}
	if _, set := os.LookupEnv("GOMAXPROCS"); !set && runtime.GOMAXPROCS(0) < workers+2 {
		runtime.GOMAXPROCS(workers + 2)
	}
}

// A caller that waits for a block job runs waiting block jobs itself when the block queue has at
// most two workers, as on a host of up to three processors: its thread is idle then, and else the
// jobs of a block run one or two at a time. With three workers it gained under 0.5 ms on the
// preprod blocks that it was measured on.
var callerHelps = queueLimits[blockQueue].workers <= 2

// The verdicts of the last batches of the pending queue are kept, by the digest of their bytes:
// the ledger validates a transaction again after its job, after each new block, and in the block
// that brings it.
const keptBatches = 4096

const scriptTimeoutMs = 120_000 // the wall-clock bound of one script, as the ledger's

// The quick_ms of a job of the pending queue that runs its scripts in the starting call, however
// long they take.
const inCall = math.MaxUint32

// The bytes that the programs that a quick call decodes may hold together. To decode more takes
// more than a few milliseconds, and a worker does it.
const loopDecodeBytes = 2 << 20

// The bytes of the reports of one job. Later failures of it keep only the start of their error.
const jobReportBytes = 4 << 20

type job struct {
	queue  uint32
	digest [sha256.Size]byte // of the batch
	raw    []byte            // the batch of a block job, until its worker reads it
	batch
	full   int64 // the full budgets that the scripts may take together
	taken  int64 // sum of the fractions charged by run, in 1/1024 of a budget
	ctx    context.Context
	cancel context.CancelFunc
	// What the runs made of the parts of the batch, which they share: a run writes to no term
	// and no Data.
	data    map[uint64]data.PlutusData // by part
	decoded map[partProgram]program
	// The bytes that the programs still to decode may hold, 0 for no limit.
	decodeLimit int
	// Written before done is closed.
	results []verdict
	reports [][]byte // of an estimate, aligned with results
	size    int      // of reports
	micros  int64    // how long the scripts ran outside the calls of the caller
	over    bool
	bad     bool // the batch of a block job does not read
	done    chan struct{}
}

// partProgram is a program part decoded under the rules of a run.
type partProgram struct {
	part                        uint64
	release, language, protocol uint32
}

var jobs struct {
	sync.Mutex
	started bool
	queued  [len(queueLimits)]sync.Cond // signals a job in the queue
	queues  [len(queueLimits)][]*job    // the jobs that wait for a worker, oldest first
	live    map[uint64]*job
	last    uint64
	// The kept verdicts, and their digests in the order they were kept, as a ring.
	kept  map[[sha256.Size]byte]keptBatch
	ring  [keptBatches][sha256.Size]byte
	newer int
}

// keptBatch is what a later job with the same batch takes.
type keptBatch struct {
	results []verdict
	taken   int64
	micros  int64
}

// startWorkers makes the workers on the first job. The caller holds the lock.
func startWorkers() {
	if jobs.started {
		return
	}
	jobs.started = true
	jobs.live, jobs.kept = map[uint64]*job{}, map[[sha256.Size]byte]keptBatch{}
	for queue, limits := range queueLimits {
		jobs.queued[queue].L = &jobs.Mutex
		for range limits.workers {
			go work(uint32(queue))
		}
	}
}

// startJob queues the runs of the batch (batch.go). A job of the pending or the block queue is
// done at once with the kept verdicts of its batch, and one of the pending queue also when its
// scripts run in this call: all of them for quick inCall, else those that end within quick ms; a
// worker runs the others from the start. The worker reads the batch of the block queue, so that
// the block loop only copies the bytes. 0 means a bad batch of another queue, a bad queue, or a
// full queue.
func startJob(raw []byte, full uint64, queue, quick uint32) uint64 {
	if queue >= uint32(len(queueLimits)) {
		return 0
	}
	ctx, cancel := context.WithCancel(context.Background())
	j := &job{queue: queue, full: int64(min(full, 1<<32)), ctx: ctx, cancel: cancel, done: make(chan struct{})}
	jobs.Lock()
	startWorkers()
	// Before the first pending transaction, as in a sync, no block has a kept verdict.
	look := queue == pendingQueue || queue == blockQueue && len(jobs.kept) > 0
	jobs.Unlock()
	var known keptBatch
	kept := false
	if look {
		j.digest = sha256.Sum256(raw)
		jobs.Lock()
		known, kept = jobs.kept[j.digest]
		jobs.Unlock()
	}
	switch {
	case kept:
		// The limit belongs to the caller, not to the serialized batch.
		// A cache hit needs neither a copy of the verdicts nor a new decode.
		j.micros, j.taken = known.micros, known.taken
		j.over = j.taken > j.full*1024
		if !j.over {
			j.results = known.results
		}
		close(j.done)
	case queue == blockQueue:
		j.raw = raw
	default:
		var ok bool
		if j.batch, ok = readBatch(raw); !ok {
			cancel()
			return 0
		}
		if queue == pendingQueue && quick == inCall {
			j.runInCall()
			close(j.done)
		} else if queue == pendingQueue && quick > 0 && j.quickly(time.Duration(quick)*time.Millisecond) {
			close(j.done)
		}
	}
	jobs.Lock()
	defer jobs.Unlock()
	select {
	case <-j.done:
	default:
		if len(jobs.queues[queue]) >= queueLimits[queue].waiting {
			cancel()
			return 0
		}
		jobs.queues[queue] = append(jobs.queues[queue], j)
		jobs.queued[queue].Signal()
	}
	jobs.last++
	jobs.live[jobs.last] = j
	return jobs.last
}

// runInCall runs the scripts of a pending job in the calling goroutine and keeps its verdicts.
func (j *job) runInCall() {
	began := time.Now()
	j.run()
	if !j.over {
		keep(j.digest, keptBatch{j.results, j.taken, time.Since(began).Microseconds()})
	}
	j.forget()
}

// quickly runs the scripts in the calling goroutine, which spares a worker's thread switches. It
// keeps nothing and returns false when they do not end within limit, or a program is too large to
// decode in the call.
func (j *job) quickly(limit time.Duration) bool {
	ctx, cancel := context.WithTimeout(j.ctx, limit)
	defer cancel()
	try := *j
	try.ctx, try.cancel, try.decodeLimit = ctx, cancel, loopDecodeBytes
	began := time.Now()
	try.run()
	if ctx.Err() != nil {
		return false
	}
	j.results, j.taken, j.over = try.results, try.taken, try.over
	if !j.over {
		keep(j.digest, keptBatch{j.results, j.taken, time.Since(began).Microseconds()})
	}
	j.forget()
	return true
}

// forget drops what only the runs need.
func (j *job) forget() {
	j.batch, j.data, j.decoded = batch{}, nil, nil
}

func work(queue uint32) {
	for {
		jobs.Lock()
		for len(jobs.queues[queue]) == 0 {
			jobs.queued[queue].Wait()
		}
		j := next(queue)
		jobs.Unlock()
		j.execute()
	}
}

// next takes the oldest waiting job of a queue, or nil. The caller holds the lock.
func next(queue uint32) *job {
	if len(jobs.queues[queue]) == 0 {
		return nil
	}
	j := jobs.queues[queue][0]
	jobs.queues[queue] = slices.Delete(jobs.queues[queue], 0, 1)
	return j
}

// execute reads the batch of a block job, runs its scripts and ends the job.
func (j *job) execute() {
	began := time.Now()
	if j.raw != nil {
		var ok bool
		j.batch, ok = readBatch(j.raw)
		j.raw, j.bad = nil, !ok
	}
	j.run()
	j.micros = time.Since(began).Microseconds()
	j.forget()
	if j.queue == pendingQueue && j.ctx.Err() == nil && !j.over {
		keep(j.digest, keptBatch{j.results, j.taken, j.micros})
	}
	close(j.done)
}

// help runs waiting block jobs on the caller's thread while it waits for j.
func (j *job) help() {
	for {
		select {
		case <-j.done:
			return
		default:
		}
		jobs.Lock()
		other := next(blockQueue)
		jobs.Unlock()
		if other == nil {
			return
		}
		other.execute()
	}
}

// keep remembers the verdicts of a batch, unless one is a fault or a timeout.
func keep(digest [sha256.Size]byte, batch keptBatch) {
	for _, r := range batch.results {
		if r.status != statusOK && r.status != statusBudgetExhausted && r.status != statusScriptFailure {
			return
		}
	}
	jobs.Lock()
	defer jobs.Unlock()
	if _, ok := jobs.kept[digest]; ok {
		return
	}
	delete(jobs.kept, jobs.ring[jobs.newer])
	jobs.ring[jobs.newer], jobs.newer = digest, (jobs.newer+1)%keptBatches
	jobs.kept[digest] = batch
}

// run evaluates the scripts in order, until the job is canceled or the scripts take more than
// j.full times the budget of one.
func (j *job) run() {
	j.results = make([]verdict, 0, len(j.runs))
	if j.queue == estimateQueue {
		j.reports = make([][]byte, 0, len(j.runs))
	}
	for _, r := range j.runs {
		if j.ctx.Err() != nil {
			return
		}
		res, why := j.judge(r)
		j.results = append(j.results, res)
		if j.queue == estimateQueue {
			j.reports = append(j.reports, j.encode(why))
		}
		j.taken += min(max(res.used.Cpu/(max(r.budget.Cpu, 0)/1024+1), res.used.Mem/(max(r.budget.Mem, 0)/1024+1)), 1024)
		if j.taken > j.full*1024 {
			j.over = true
			return
		}
	}
}

// judge evaluates one run.
func (j *job) judge(r jobRun) (verdict, *report) {
	if r.program >= uint64(len(j.parts)) || r.costs >= uint64(len(j.parts)) {
		return verdict{status: statusMalformedInput}, nil
	}
	return judge(request{
		ctx: j.ctx, release: r.release, language: r.language, protocolMajor: r.protocolMajor,
		program: j.parts[r.program], costs: j.parts[r.costs], budget: r.budget, timeoutMs: scriptTimeoutMs,
	}, source{
		arguments: func() ([]data.PlutusData, bool) { return j.arguments(r.arguments) },
		program:   func(rules rules) program { return j.program(r, rules) },
		explain:   j.queue == estimateQueue,
	})
}

// program decodes the program of a run, once for all runs of it. It cancels the job when the
// program is too large to decode in the call.
func (j *job) program(r jobRun, rules rules) program {
	key := partProgram{r.program, r.release, r.language, r.protocolMajor}
	if p, ok := j.decoded[key]; ok {
		return p
	}
	p := preparedProgram(rules, r.release, r.language, r.protocolMajor, j.parts[r.program], j.decodeLimit)
	if p.tooLarge {
		j.cancel()
		return p
	}
	if j.decodeLimit > 0 && p.decoded {
		j.decodeLimit = max(j.decodeLimit-p.held, 1)
	}
	if len(j.runs) == 1 {
		return p
	}
	if j.decoded == nil {
		j.decoded = map[partProgram]program{}
	}
	j.decoded[key] = p
	return p
}

// arguments gives the Data of the arguments of a run, false for bytes that are not Data.
func (j *job) arguments(of []argument) ([]data.PlutusData, bool) {
	out := make([]data.PlutusData, len(of))
	for i, a := range of {
		var ok bool
		if out[i], ok = j.argument(a); !ok {
			return nil, false
		}
	}
	return out, true
}

func (j *job) argument(a argument) (data.PlutusData, bool) {
	switch a.kind {
	case itemArgument:
		item, err := data.Decode(a.item)
		return item, err == nil
	case partArgument:
		if item, ok := j.data[a.at]; ok {
			return item, true
		}
		if a.at >= uint64(len(j.parts)) {
			return nil, false
		}
		item, err := data.Decode(j.parts[a.at])
		if err != nil {
			return nil, false
		}
		if j.data == nil {
			j.data = map[uint64]data.PlutusData{}
		}
		j.data[a.at] = item
		return item, true
	default:
		fields, ok := j.arguments(a.fields)
		if !ok {
			return nil, false
		}
		return data.NewConstr(a.at, fields...), true
	}
}

// encode writes the report of a run for the caller: the CBOR array of its error and traces.
func (j *job) encode(why *report) []byte {
	if why == nil {
		return nil
	}
	if why.Traces == nil {
		why.Traces = []string{}
	}
	if j.size > jobReportBytes {
		cut := min(len(why.Error), 256)
		for cut < len(why.Error) && !utf8.RuneStart(why.Error[cut]) {
			cut--
		}
		why.Error, why.Traces = strings.Clone(why.Error[:cut]), []string{}
	}
	encoded, err := cbor.Marshal(why)
	if err != nil {
		return nil
	}
	j.size += len(encoded)
	return encoded
}

func liveJob(id uint64) *job {
	jobs.Lock()
	defer jobs.Unlock()
	return jobs.live[id]
}

// pollJob reports a job, and first blocks until it is done if wait is set.
func pollJob(id uint64, wait bool) int32 {
	j := liveJob(id)
	if j == nil {
		return jobUnknown
	}
	if wait {
		if callerHelps && j.queue == blockQueue {
			j.help()
		}
		<-j.done
	}
	select {
	case <-j.done:
		if j.over {
			return jobOver
		}
		return jobDone
	default:
		return jobRunning
	}
}

// jobResult is the verdict of run i of a finished job.
func jobResult(id, i uint64) (verdict, bool) {
	j := liveJob(id)
	if j == nil {
		return verdict{}, false
	}
	select {
	case <-j.done:
		if j.bad {
			return verdict{status: statusEngineFault}, true
		}
		if i < uint64(len(j.results)) {
			return j.results[i], true
		}
	default:
	}
	return verdict{}, false
}

// jobReport is the report of run i of a finished job of the estimates, nil for none.
func jobReport(id, i uint64) []byte {
	j := liveJob(id)
	if j == nil {
		return nil
	}
	select {
	case <-j.done:
		if i < uint64(len(j.reports)) {
			return j.reports[i]
		}
	default:
	}
	return nil
}

// jobMicros is how long the scripts of a finished job ran, but not in the call that started it:
// by a worker or a waiting caller, or earlier for kept verdicts.
func jobMicros(id uint64) int64 {
	j := liveJob(id)
	if j == nil {
		return 0
	}
	select {
	case <-j.done:
		return j.micros
	default:
		return 0
	}
}

// endJob cancels a job and forgets it. A waiting job leaves the queue.
func endJob(id uint64) {
	jobs.Lock()
	defer jobs.Unlock()
	if j := jobs.live[id]; j != nil {
		j.cancel()
		delete(jobs.live, id)
		if i := slices.Index(jobs.queues[j.queue], j); i >= 0 {
			jobs.queues[j.queue] = slices.Delete(jobs.queues[j.queue], i, i+1)
		}
	}
}
