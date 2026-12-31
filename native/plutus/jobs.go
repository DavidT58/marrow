package main

import (
	"context"
	"slices"
	"sync"

	"github.com/blinklabs-io/plutigo/cek"
	"github.com/fxamacker/cbor/v2"
)

// An estimate runs its scripts on a worker goroutine, so that the loop of the caller stays
// free. The caller polls the job and ends it.

const (
	estimateWorkers  = 2
	waitingEstimates = 32
	scriptTimeoutMs  = 120_000 // the wall-clock bound of one script, as the ledger's
)

// jobRun is one script of a job, as the caller encodes it.
type jobRun struct {
	_                                struct{} `cbor:",toarray"`
	Release, Language, ProtocolMajor uint32
	CPU, Memory                      int64
	Program, Arguments, Costs        []byte
}

type job struct {
	runs   []jobRun
	full   int64 // the full budgets that the scripts may take together
	ctx    context.Context
	cancel context.CancelFunc
	// Written by the worker before it closes done.
	results []verdict
	over    bool
	done    chan struct{}
}

var jobs struct {
	sync.Mutex
	queued sync.Cond // signals a job in queue
	queue  []*job    // the jobs that wait for a worker, oldest first
	live   map[uint64]*job
	last   uint64
}

// startJob queues the runs of the CBOR batch. 0 means a bad batch or a full queue.
func startJob(batch []byte, full uint64) uint64 {
	var runs []jobRun
	if err := cbor.Unmarshal(batch, &runs); err != nil {
		return 0
	}
	ctx, cancel := context.WithCancel(context.Background())
	j := &job{runs: runs, full: int64(min(full, 1<<32)), ctx: ctx, cancel: cancel, done: make(chan struct{})}
	jobs.Lock()
	defer jobs.Unlock()
	if jobs.live == nil {
		jobs.queued.L, jobs.live = &jobs.Mutex, map[uint64]*job{}
		for range estimateWorkers {
			go work()
		}
	}
	if len(jobs.queue) >= waitingEstimates {
		cancel()
		return 0
	}
	jobs.queue = append(jobs.queue, j)
	jobs.queued.Signal()
	jobs.last++
	jobs.live[jobs.last] = j
	return jobs.last
}

func work() {
	for {
		jobs.Lock()
		for len(jobs.queue) == 0 {
			jobs.queued.Wait()
		}
		j := jobs.queue[0]
		jobs.queue = slices.Delete(jobs.queue, 0, 1)
		jobs.Unlock()
		j.run()
		close(j.done)
	}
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
		if i < uint64(len(j.results)) {
			return j.results[i], true
		}
	default:
	}
	return verdict{}, false
}

// endJob cancels a job and forgets it. A waiting job leaves the queue.
func endJob(id uint64) {
	jobs.Lock()
	defer jobs.Unlock()
	if j := jobs.live[id]; j != nil {
		j.cancel()
		delete(jobs.live, id)
		if i := slices.Index(jobs.queue, j); i >= 0 {
			jobs.queue = slices.Delete(jobs.queue, i, i+1)
		}
	}
}
