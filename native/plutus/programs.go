package main

import (
	"bytes"
	"container/list"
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
	// A decoded program keeps 25 to 35 bytes for each byte of the script.
	keptPerByte  = 40
	keptOverhead = 512
	keptBytes    = 64 << 20
	seenPrograms = 1 << 16
)

type programKey struct {
	hash                        uint64
	release, language, protocol uint32
}

type keptProgram struct {
	key      programKey
	program  []byte
	prepared *cek.PreparedProgram // nil: the script fails in phase 2
}

var programs = struct {
	sync.Mutex
	seed    maphash.Seed
	seen    [seenPrograms]uint64 // the hash of a program that ran, at its low bits
	entries map[programKey]*list.Element
	order   list.List // of *keptProgram, the most recently used first
	size    int
}{seed: maphash.MakeSeed(), entries: map[programKey]*list.Element{}}

// preparedProgram is the decoded program of a script, nil if it fails in phase 2. A program that
// does not decode fails so (CodecError), and so does one of a UPLC version that the language does
// not run or with a free variable (mkTermToEvaluate).
func preparedProgram(r rules, release, language, protocol uint32, program []byte) *cek.PreparedProgram {
	key := programKey{maphash.Bytes(programs.seed, program), release, language, protocol}
	programs.Lock()
	if element, ok := programs.entries[key]; ok {
		if kept := element.Value.(*keptProgram); bytes.Equal(kept.program, program) {
			programs.order.MoveToFront(element)
			programs.Unlock()
			return kept.prepared
		}
	}
	slot := &programs.seen[key.hash%seenPrograms]
	again := *slot == key.hash
	*slot = key.hash
	programs.Unlock()
	d := decoder{rules: r, data: program, build: true}
	version, term, ok := d.script()
	var result *cek.PreparedProgram
	if ok && r.runs(version) && !d.open {
		result = prepared(version, term)
	}
	if again {
		keepProgram(&keptProgram{key, bytes.Clone(program), result})
	}
	return result
}

func keptSize(kept *keptProgram) int { return keptOverhead + keptPerByte*len(kept.program) }

func keepProgram(kept *keptProgram) {
	if keptSize(kept) > keptBytes {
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
