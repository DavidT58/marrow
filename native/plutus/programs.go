package main

import (
	"bytes"
	"container/list"
	"fmt"
	"hash/maphash"
	"sync"

	"github.com/blinklabs-io/plutigo/cek"
)

// Blocks run the scripts of the same exchanges again and again, and to decode a script of
// 14 kB takes about as long as to run it. The program of a script that runs a second time stays
// decoded, so that a flood of new scripts does not push the common ones out. A run never
// changes a term or a constant of a program: TestProgramsRunConcurrently runs kept programs on
// several threads, and `go test -race` checks it.
const (
	keptOverhead = 512
	keptBytes    = 64 << 20
	// A decoded program above this is not kept: a script of 16 kB holds about 600 kB, and a
	// longer type of its constants can make it hold thousands of times as much.
	keptMax      = 4 << 20
	seenPrograms = 1 << 16
)

type programKey struct {
	hash                        uint64
	release, language, protocol uint32
}

// program is what a script decodes to.
type program struct {
	prepared *cek.PreparedProgram // nil: the script fails in phase 2
	failure  string               // why it does
	held     int                  // the bytes that prepared holds
	decoded  bool                 // decoded by this call, not a kept one
	tooLarge bool                 // not decoded: it holds more than the limit of the caller
}

type keptProgram struct {
	key    programKey
	script []byte
	program
}

var programs = struct {
	sync.Mutex
	seed    maphash.Seed
	seen    [seenPrograms]uint64 // the hash of a program that ran, at its low bits
	entries map[programKey]*list.Element
	order   list.List // of *keptProgram, the most recently used first
	size    int
}{seed: maphash.MakeSeed(), entries: map[programKey]*list.Element{}}

// preparedProgram is the decoded program of a script. A program that does not decode fails in
// phase 2 (CodecError), and so does one of a UPLC version that the language does not run or with a
// free variable (mkTermToEvaluate). One that would hold more than limit bytes, 0 for none, is not
// decoded.
func preparedProgram(r rules, release, language, protocol uint32, script []byte, limit int) program {
	key := programKey{maphash.Bytes(programs.seed, script), release, language, protocol}
	programs.Lock()
	if element, ok := programs.entries[key]; ok {
		if kept := element.Value.(*keptProgram); bytes.Equal(kept.script, script) {
			programs.order.MoveToFront(element)
			programs.Unlock()
			return kept.program
		}
	}
	slot := &programs.seen[key.hash%seenPrograms]
	again := *slot == key.hash
	programs.Unlock()
	d := decoder{rules: r, data: script, build: true, limit: limit}
	version, term, ok := d.script()
	if d.full() {
		return program{tooLarge: true}
	}
	result := program{held: d.held}
	switch {
	case !ok:
		result.failure = undecodable
	case !r.runs(version):
		result.failure = fmt.Sprintf("Your script has a Plutus Core version of %d.%d.%d. This is "+
			"not supported in PlutusV%d and major protocol version %d.",
			version[0], version[1], version[2], language, protocol)
	case d.open:
		result.failure = fmt.Sprintf("Free index: %d", d.free)
	default:
		result.prepared = prepared(version, term)
	}
	if again {
		keepProgram(&keptProgram{key, bytes.Clone(script), result})
	} else {
		programs.Lock()
		*slot = key.hash
		programs.Unlock()
	}
	result.decoded = true
	return result
}

func keptSize(kept *keptProgram) int { return keptOverhead + len(kept.script) + kept.held }

func keepProgram(kept *keptProgram) {
	if keptSize(kept) > keptMax {
		return
	}
	programs.Lock()
	defer programs.Unlock()
	if _, ok := programs.entries[kept.key]; ok {
		return // another thread kept it, or a program with the same hash
	}
	programs.entries[kept.key] = programs.order.PushFront(kept)
	programs.size += keptSize(kept)
	for programs.size > keptBytes {
		oldest := programs.order.Remove(programs.order.Back()).(*keptProgram)
		delete(programs.entries, oldest.key)
		programs.size -= keptSize(oldest)
	}
}
