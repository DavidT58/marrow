// Command fault is a test-only stand-in for libmarrow_plutus_go.so that
// dereferences nil on every call. scripts/plutus.sh test puts it beside the
// real loader, to prove that a Go fault comes back as a status inside a host
// with its own fault handler. The library build does not include it.
package main

/*
#cgo CFLAGS: -I${SRCDIR}/../..
#include "marrow_plutus.h"

extern __typeof__(marrow_plutus_eval) marrow_plutus_go_eval;
extern __typeof__(marrow_plutus_well_formed) marrow_plutus_go_well_formed;
*/
import "C"

//export marrow_plutus_go_eval
func marrow_plutus_go_eval(
	release, language, protocolMajor C.uint32_t,
	program *C.marrow_plutus_byte, programLen C.size_t,
	arguments *C.marrow_plutus_byte, argumentsLen C.size_t,
	costs *C.marrow_plutus_byte, costsLen C.size_t,
	cpu, memory, timeoutMs C.int64_t,
	usedCPU, usedMemory *C.int64_t,
) (status C.int32_t) {
	*usedCPU, *usedMemory = 0, 0
	defer func() {
		if recover() != nil {
			status = C.MARROW_PLUTUS_ENGINE_FAULT
		}
	}()
	fault()
	return C.MARROW_PLUTUS_OK
}

//export marrow_plutus_go_well_formed
func marrow_plutus_go_well_formed(
	release, language C.uint32_t,
	protocolMajor C.uint64_t,
	program *C.marrow_plutus_byte, programLen C.size_t,
) (status C.int32_t) {
	defer func() {
		if recover() != nil {
			status = C.MARROW_PLUTUS_UNDECIDED
		}
	}()
	fault()
	return C.MARROW_PLUTUS_WELL_FORMED
}

func fault() {
	var missing *int
	println(*missing)
}

func main() {}
