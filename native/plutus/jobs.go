package main

import (
	"context"
	"crypto/sha256"
	"runtime"
	"slices"
	"sync"
	"time"

	"github.com/blinklabs-io/plutigo/cek"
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

// jobRun is one script of a job, as the caller encodes it.
type jobRun struct {
	_                                struct{} `cbor:",toarray"`
	Release, Language, ProtocolMajor uint32
	CPU, Memory                      int64
	Program, Arguments, Costs        []byte
}

type job struct {
	queue  uint32
	digest [sha256.Size]byte // of the batch
	batch  []byte            // of a block job, until its worker reads it
	runs   []jobRun
	full   int64 // the full budgets that the scripts may take together
	ctx    context.Context
	cancel context.CancelFunc
	// Written before done is closed.
	results []verdict
	micros  int64 // how long the scripts ran outside the calls of the caller
	over    bool
	bad     bool // the batch of a block job does not read
	done    chan struct{}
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

// startJob queues the runs of the batch, a CBOR sequence. A job of the pending or the block queue
// is done at once with the kept verdicts of its batch, and one of the pending queue also when its
// scripts run in this call within quick ms; else a worker runs them from the start. The worker
// reads the batch of the block queue, so that the block loop only copies the bytes. 0 means a bad
// batch of another queue, a bad queue, or a full queue.
func startJob(batch []byte, full uint64, queue, quick uint32) uint64 {
	if queue >= uint32(len(queueLimits)) {
		return 0
	}
	ctx, cancel := context.WithCancel(context.Background())
	j := &job{queue: queue, full: int64(min(full, 1<<32)), ctx: ctx, cancel: cancel, done: make(chan struct{})}
	if queue == blockQueue {
		j.batch = batch
	} else {
		var ok bool
		if j.runs, ok = readBatch(batch); !ok {
			cancel()
			return 0
		}
	}
	jobs.Lock()
	startWorkers()
	// Before the first pending transaction, as in a sync, no block has a kept verdict.
	look := queue == pendingQueue || queue == blockQueue && len(jobs.kept) > 0
	jobs.Unlock()
	var known keptBatch
	kept := false
	if look {
		j.digest = sha256.Sum256(batch)
		jobs.Lock()
		known, kept = jobs.kept[j.digest]
		jobs.Unlock()
	}
	if kept {
		j.results, j.micros = known.results, known.micros
		close(j.done)
	} else if queue == pendingQueue && quick > 0 && j.quickly(time.Duration(quick)*time.Millisecond) {
		close(j.done)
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

// readBatch reads the runs of a batch, a CBOR sequence.
func readBatch(batch []byte) (runs []jobRun, ok bool) {
	for rest := batch; len(rest) > 0; {
		var r jobRun
		var err error
		if rest, err = cbor.UnmarshalFirst(rest, &r); err != nil {
			return nil, false
		}
		runs = append(runs, r)
	}
	return runs, true
}

// quickly runs the scripts in the calling goroutine, which spares a worker's thread switches. It
// keeps nothing and returns false when they do not end within limit.
func (j *job) quickly(limit time.Duration) bool {
	ctx, cancel := context.WithTimeout(j.ctx, limit)
	defer cancel()
	try := *j
	try.ctx = ctx
	began := time.Now()
	try.run()
	if ctx.Err() != nil {
		return false
	}
	j.results, j.over = try.results, try.over
	if !j.over {
		keep(j.digest, keptBatch{j.results, time.Since(began).Microseconds()})
	}
	return true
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
	if j.batch != nil {
		var ok bool
		j.runs, ok = readBatch(j.batch)
		j.batch, j.bad = nil, !ok
	}
	j.run()
	j.micros = time.Since(began).Microseconds()
	j.runs = nil
	if j.queue == pendingQueue && j.ctx.Err() == nil && !j.over {
		keep(j.digest, keptBatch{j.results, j.micros})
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
	var taken int64 // in 1/1024 of a full budget, which cannot overflow
	for _, r := range j.runs {
		if j.ctx.Err() != nil {
			return
		}
		budget := cek.ExBudget{Cpu: r.CPU, Mem: r.Memory}
		res := evaluate(request{
			ctx: j.ctx, release: r.Release, language: r.Language, protocolMajor: r.ProtocolMajor,
			program: r.Program, arguments: r.Arguments, costs: r.Costs, budget: budget, timeoutMs: scriptTimeoutMs,
		})
		j.results = append(j.results, res)
		taken += min(max(res.used.Cpu/(max(budget.Cpu, 0)/1024+1), res.used.Mem/(max(budget.Mem, 0)/1024+1)), 1024)
		if taken > j.full*1024 {
			j.over = true
			return
		}
	}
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
