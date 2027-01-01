// Command plutus builds libmarrow_plutus_go, the Go side of libmarrow_plutus:
// the C ABI of Marrow over the pinned plutigo CEK machine. marrow_plutus.h is
// the contract; loader/loader.c is the library that hosts link.
package main

/*
#include "marrow_plutus.h"

// The loader calls these exports with the public signatures; the compiler checks them.
extern __typeof__(marrow_plutus_eval) marrow_plutus_go_eval;
extern __typeof__(marrow_plutus_well_formed) marrow_plutus_go_well_formed;
*/
import "C"

import (
	"math"
	"unsafe"

	"github.com/blinklabs-io/plutigo/cek"
)

// Status values, defined once in marrow_plutus.h.
const (
	statusOK              int32 = C.MARROW_PLUTUS_OK
	statusBudgetExhausted int32 = C.MARROW_PLUTUS_BUDGET_EXHAUSTED
	statusScriptFailure   int32 = C.MARROW_PLUTUS_SCRIPT_FAILURE
	statusBadCostModel    int32 = C.MARROW_PLUTUS_BAD_COST_MODEL
	statusInterrupted     int32 = C.MARROW_PLUTUS_INTERRUPTED
	statusMalformedInput  int32 = C.MARROW_PLUTUS_MALFORMED_INPUT
	statusEngineFault     int32 = C.MARROW_PLUTUS_ENGINE_FAULT
)

// Releases, defined once in marrow_plutus.h.
const (
	release136 uint32 = C.MARROW_PLUTUS_RELEASE_1_36
	release145 uint32 = C.MARROW_PLUTUS_RELEASE_1_45
	release171 uint32 = C.MARROW_PLUTUS_RELEASE_1_71
)

// Script check results, defined once in marrow_plutus.h.
const (
	scriptWellFormed int32 = C.MARROW_PLUTUS_WELL_FORMED
	scriptMalformed  int32 = C.MARROW_PLUTUS_MALFORMED_SCRIPT
	scriptUndecided  int32 = C.MARROW_PLUTUS_UNDECIDED
)

//export marrow_plutus_go_well_formed
func marrow_plutus_go_well_formed(
	release, language C.uint32_t,
	protocolMajor C.uint64_t,
	program *C.marrow_plutus_byte, programLen C.size_t,
) C.int32_t {
	programBytes, ok := copyBytes(program, programLen)
	if !ok {
		return C.int32_t(scriptUndecided)
	}
	return C.int32_t(wellFormed(uint32(release), uint32(language), uint64(protocolMajor), programBytes))
}

//export marrow_plutus_go_eval
func marrow_plutus_go_eval(
	release, language, protocolMajor C.uint32_t,
	program *C.marrow_plutus_byte, programLen C.size_t,
	arguments *C.marrow_plutus_byte, argumentsLen C.size_t,
	costs *C.marrow_plutus_byte, costsLen C.size_t,
	cpu, memory, timeoutMs C.int64_t,
	usedCPU, usedMemory *C.int64_t,
) C.int32_t {
	if usedCPU == nil || usedMemory == nil {
		return C.int32_t(statusMalformedInput)
	}
	*usedCPU, *usedMemory = 0, 0

	programBytes, programOK := copyBytes(program, programLen)
	argumentBytes, argumentsOK := copyBytes(arguments, argumentsLen)
	costBytes, costsOK := copyBytes(costs, costsLen)
	if !programOK || !argumentsOK || !costsOK {
		return C.int32_t(statusMalformedInput)
	}
	res := evaluate(request{
		release:       uint32(release),
		language:      uint32(language),
		protocolMajor: uint32(protocolMajor),
		program:       programBytes,
		arguments:     argumentBytes,
		costs:         costBytes,
		budget:        cek.ExBudget{Cpu: int64(cpu), Mem: int64(memory)},
		timeoutMs:     int64(timeoutMs),
	})
	*usedCPU = C.int64_t(res.used.Cpu)
	*usedMemory = C.int64_t(res.used.Mem)
	return C.int32_t(res.status)
}

// Job states, defined once in marrow_plutus.h.
const (
	jobRunning int32 = C.MARROW_PLUTUS_JOB_RUNNING
	jobDone    int32 = C.MARROW_PLUTUS_JOB_DONE
	jobOver    int32 = C.MARROW_PLUTUS_JOB_OVER
	jobUnknown int32 = C.MARROW_PLUTUS_JOB_UNKNOWN
)

//export marrow_plutus_go_job_start
func marrow_plutus_go_job_start(batch *C.marrow_plutus_byte, batchLen C.size_t, full C.uint64_t, queue, quick C.uint32_t) C.uint64_t {
	bytes, ok := copyBytes(batch, batchLen)
	if !ok {
		return 0
	}
	return C.uint64_t(startJob(bytes, uint64(full), uint32(queue), uint32(quick)))
}

//export marrow_plutus_go_job_poll
func marrow_plutus_go_job_poll(job C.uint64_t, wait C.int32_t) C.int32_t {
	return C.int32_t(pollJob(uint64(job), wait != 0))
}

//export marrow_plutus_go_job_result
func marrow_plutus_go_job_result(job, index C.uint64_t, usedCPU, usedMemory *C.int64_t) C.int32_t {
	if usedCPU == nil || usedMemory == nil {
		return C.int32_t(statusMalformedInput)
	}
	res, ok := jobResult(uint64(job), uint64(index))
	if !ok {
		res = verdict{status: statusEngineFault}
	}
	*usedCPU, *usedMemory = C.int64_t(res.used.Cpu), C.int64_t(res.used.Mem)
	return C.int32_t(res.status)
}

//export marrow_plutus_go_job_report
func marrow_plutus_go_job_report(job, index C.uint64_t, report *C.uint8_t, capacity C.size_t) C.size_t {
	why := jobReport(uint64(job), uint64(index))
	if report != nil && uint64(capacity) >= uint64(len(why)) {
		copy(unsafe.Slice((*byte)(unsafe.Pointer(report)), len(why)), why)
	}
	return C.size_t(len(why))
}

//export marrow_plutus_go_job_micros
func marrow_plutus_go_job_micros(job C.uint64_t) C.uint64_t {
	return C.uint64_t(jobMicros(uint64(job)))
}

//export marrow_plutus_go_job_end
func marrow_plutus_go_job_end(job C.uint64_t) {
	endJob(uint64(job))
}

// copyBytes copies a caller buffer into Go memory, so that nothing in Go can
// refer to C memory after the call, whatever the evaluator retains.
func copyBytes(p *C.marrow_plutus_byte, n C.size_t) ([]byte, bool) {
	switch {
	case n == 0:
		return nil, true
	case p == nil || uint64(n) > math.MaxInt32:
		return nil, false
	}
	return C.GoBytes(unsafe.Pointer(p), C.int(n)), true
}

func main() {}
