package main

import "github.com/blinklabs-io/plutigo/cek"

// The batch of a job is a CBOR sequence of parts, which are byte strings, and of runs. A part
// is what several runs use, such as a program, a cost model or the TxInfo of a language, and the
// parts are numbered from 0 in their order. A run is the array of release, language,
// protocol_major, cpu, memory (its budget), the parts of its program and cost model, and the
// array of its arguments. An argument is a byte string that holds one Data item, the number of a
// part that holds one, or the array of a constructor and its fields.

type batch struct {
	parts [][]byte // slices of the bytes of the job
	runs  []jobRun
}

type jobRun struct {
	release, language, protocolMajor uint32
	budget                           cek.ExBudget
	program, costs                   uint64 // parts
	arguments                        []argument
}

type argumentKind uint8

const (
	itemArgument   argumentKind = iota // item holds one Data item
	partArgument                       // the part at holds one
	constrArgument                     // constructor at of fields
)

type argument struct {
	kind   argumentKind
	at     uint64
	item   []byte
	fields []argument
}

// The deepest constructor of an argument that a batch may hold.
const maxArgumentDepth = 16

// readBatch reads a batch without a copy of its bytes.
func readBatch(raw []byte) (batch, bool) {
	var b batch
	r := reader{rest: raw}
	for len(r.rest) > 0 && !r.bad {
		if r.rest[0]>>5 == 2 {
			b.parts = append(b.parts, r.bytes())
			continue
		}
		if r.array() != 8 {
			return batch{}, false
		}
		run := jobRun{release: r.word(), language: r.word(), protocolMajor: r.word()}
		run.budget.Cpu, run.budget.Mem = r.int(), r.int()
		run.program, run.costs = r.uint(), r.uint()
		run.arguments = r.arguments(r.array(), 0)
		b.runs = append(b.runs, run)
	}
	return b, !r.bad
}

// reader reads the CBOR items of a batch, all of definite length. A read that fails sets bad
// and gives zero.
type reader struct {
	rest []byte
	bad  bool
}

// head reads the major type and the argument of the next item.
func (r *reader) head() (major byte, n uint64) {
	if r.bad || len(r.rest) == 0 {
		r.bad = true
		return 0, 0
	}
	major, info := r.rest[0]>>5, r.rest[0]&0x1f
	r.rest = r.rest[1:]
	if info < 24 {
		return major, uint64(info)
	}
	size := 1 << (info - 24)
	if info > 27 || len(r.rest) < size {
		r.bad = true
		return 0, 0
	}
	for _, octet := range r.rest[:size] {
		n = n<<8 | uint64(octet)
	}
	r.rest = r.rest[size:]
	return major, n
}

func (r *reader) item(major byte) uint64 {
	got, n := r.head()
	if got != major {
		r.bad = true
		return 0
	}
	return n
}

func (r *reader) uint() uint64 { return r.item(0) }

func (r *reader) word() uint32 {
	n := r.uint()
	if n > 0xffffffff {
		r.bad = true
	}
	return uint32(n)
}

func (r *reader) int() int64 {
	major, n := r.head()
	if major > 1 || n > 1<<63-1 {
		r.bad = true
		return 0
	}
	if major == 1 {
		return -1 - int64(n)
	}
	return int64(n)
}

// array reads the head of an array, and refuses a length that the rest cannot hold.
func (r *reader) array() int {
	n := r.item(4)
	if n > uint64(len(r.rest)) {
		r.bad = true
		return 0
	}
	return int(n)
}

// bytes reads a byte string.
func (r *reader) bytes() []byte {
	n := r.item(2)
	if n > uint64(len(r.rest)) {
		r.bad = true
		return nil
	}
	content := r.rest[:n:n]
	r.rest = r.rest[n:]
	return content
}

// arguments reads the n arguments of a run or a constructor at depth.
func (r *reader) arguments(n, depth int) []argument {
	out := make([]argument, 0, n)
	for range n {
		if r.bad || len(r.rest) == 0 {
			r.bad = true
			return nil
		}
		switch r.rest[0] >> 5 {
		case 0:
			out = append(out, argument{kind: partArgument, at: r.uint()})
		case 2:
			out = append(out, argument{kind: itemArgument, item: r.bytes()})
		default:
			fields := r.array()
			if fields == 0 || depth == maxArgumentDepth {
				r.bad = true
				return nil
			}
			at := r.uint()
			out = append(out, argument{kind: constrArgument, at: at, fields: r.arguments(fields-1, depth+1)})
		}
	}
	return out
}
