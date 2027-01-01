package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"reflect"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unsafe"

	"github.com/blinklabs-io/plutigo/builtin"
	"github.com/blinklabs-io/plutigo/cek"
	"github.com/blinklabs-io/plutigo/data"
	"github.com/blinklabs-io/plutigo/lang"
	"github.com/blinklabs-io/plutigo/syn"
)

// maxProtocolMajor is the newest protocol version whose rules this library
// matches. A newer one is refused: at protocol 12 the pinned plutigo admits
// builtins that the reference has not released.
const maxProtocolMajor = uint32(builtin.VanRossemProtoVersion)

// ledgerLanguages maps the ABI language numbers 1..3.
var ledgerLanguages = [...]lang.LanguageVersion{
	lang.LanguageVersionV1,
	lang.LanguageVersionV2,
	lang.LanguageVersionV3,
}

// request is one evaluation. evaluate keeps references to the slices.
type request struct {
	ctx           context.Context // cancels it; nil for no cancellation
	release       uint32
	language      uint32
	protocolMajor uint32
	program       []byte
	arguments     []byte
	costs         []byte
	budget        cek.ExBudget
	timeoutMs     int64
}

type verdict struct {
	status int32
	used   cek.ExBudget
}

func evaluate(req request) (res verdict) {
	// A panic in the decoder or the cost model must not take down the host
	// process. The machine reports its own panics as InternalError.
	defer func() {
		if r := recover(); r != nil {
			logFault("evaluation", r, req.program)
			res = verdict{status: statusEngineFault}
		}
	}()

	r, ok := newRules(req.release, req.language, uint64(req.protocolMajor))
	if !ok || req.protocolMajor == 0 || req.budget.Cpu < 0 || req.budget.Mem < 0 ||
		req.timeoutMs < 0 {
		return verdict{status: statusMalformedInput}
	}
	if req.protocolMajor > maxProtocolMajor {
		return verdict{status: statusEngineFault}
	}
	if req.timeoutMs == 0 {
		return verdict{status: statusInterrupted}
	}
	limit := time.Duration(min(req.timeoutMs, int64(math.MaxInt64/time.Millisecond))) * time.Millisecond
	parent := req.ctx
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithTimeout(parent, limit)
	defer cancel()

	model, ok := modelFor(req.language, req.protocolMajor, req.costs)
	if !ok {
		return verdict{status: statusBadCostModel}
	}
	arguments, ok := decodeList(req.arguments)
	if !ok {
		return verdict{status: statusMalformedInput}
	}
	program := preparedProgram(r, req.release, req.language, req.protocolMajor, req.program)
	if program == nil {
		return verdict{status: statusScriptFailure}
	}

	ledger := ledgerLanguages[req.language-1]
	// A machine keeps its memory from one run to the next, so a reused one allocates about a
	// twelfth as much. One that did not end its run as a verdict is not reused.
	machine, _ := model.machines.Get().(*cek.Machine[syn.DeBruijn])
	if machine == nil {
		machine = cek.NewMachine[syn.DeBruijn](ledger, cek.DefaultSlippage, model.context)
	}
	machine.ExBudget = req.budget
	resultIsUnit, err := cek.RunPreparedScriptContext(ctx, machine, program, arguments...)
	status := classify(err, ledger, resultIsUnit)
	if status == statusInterrupted || status == statusEngineFault {
		if parent.Err() == nil { // not the caller's own cancellation
			logFault("evaluation", err, req.program)
		}
		return verdict{status: status}
	}
	used := req.budget.Sub(&machine.ExBudget)
	model.machines.Put(machine)
	return verdict{status: status, used: used}
}

// The bounds of the fault log: enough to reproduce a script that a transaction can hold, and
// no more lines than an operator can read, however many such scripts arrive.
const (
	maxLoggedProgram = 32 << 10 // bytes, 64 KiB of hex
	maxFaultsLogged  = 8        // per minute
)

var faultLog = struct {
	sync.Mutex
	out    io.Writer
	window time.Time
	lines  int
}{out: os.Stderr}

// logFault records on stderr a fault of this library, or an evaluation that exceeded its
// wall-clock bound, with the program that reproduces it. The caller gets no verdict.
func logFault(what string, cause any, program []byte) {
	faultLog.Lock()
	defer faultLog.Unlock()
	if now := time.Now(); now.Sub(faultLog.window) >= time.Minute {
		faultLog.window, faultLog.lines = now, 0
	}
	if faultLog.lines++; faultLog.lines > maxFaultsLogged {
		return
	}
	fmt.Fprintf(faultLog.out, "marrow_plutus: %s fault: %.1024v\nprogram of %d bytes %x\n%s",
		what, cause, len(program), program[:min(len(program), maxLoggedProgram)], debug.Stack())
}

// prepared lets plutigo run a decoded program without its structure walk. The walk refuses
// more than 1,000,000 nodes and depth 100,000, limits that the ledger does not have, and
// plutigo has no public switch. The decoder makes only what the walk checks for: a tree of
// typed constants and no free variable where the reference looks for one.
func prepared(version lang.LanguageVersion, term syn.Term[syn.DeBruijn]) *cek.PreparedProgram {
	program := &cek.PreparedProgram{}
	fields := reflect.ValueOf(program).Elem()
	set := func(name string, value any) {
		field := fields.FieldByName(name)
		reflect.NewAt(field.Type(), unsafe.Pointer(field.UnsafeAddr())).Elem().Set(reflect.ValueOf(value))
	}
	set("term", term)
	set("version", version)
	set("validated", true)
	set("fullScope", true)
	return program
}

// classify separates the script's verdict from the faults of this host.
func classify(err error, version lang.LanguageVersion, resultIsUnit bool) int32 {
	switch {
	case err == nil:
		// PlutusV3 must return unit; V1 and V2 results are ignored.
		if version == lang.LanguageVersionV3 && !resultIsUnit {
			return statusScriptFailure
		}
		return statusOK
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, context.Canceled):
		return statusInterrupted
	case cek.IsBudgetError(err):
		return statusBudgetExhausted
	case recovered(err):
		return statusEngineFault
	default:
		// Every other error comes from the script.
		return statusScriptFailure
	}
}

// recovered reports a panic that the machine turned into an error. An InternalError alone does
// not: the machine also makes one from each plain error of a builtin, such as mkCons on a list
// of another type (normalizeEvalError).
func recovered(err error) bool {
	var internal *cek.InternalError
	return errors.As(err, &internal) && strings.HasPrefix(internal.Message, "panic during evaluation")
}

// cachedModel is the last cost model context of a language, with the machines that used it. The
// protocol changes its cost models rarely, so most calls reuse both.
type cachedModel struct {
	protocolMajor uint32
	costs         []byte
	context       *cek.EvalContext
	machines      sync.Pool // of *cek.Machine[syn.DeBruijn]
}

var modelCache [len(ledgerLanguages)]atomic.Pointer[cachedModel]

// modelFor builds the evaluation context from exactly the given model,
// or returns false. It never substitutes a default model.
func modelFor(language, protocolMajor uint32, costs []byte) (*cachedModel, bool) {
	slot := &modelCache[language-1]
	if m := slot.Load(); m != nil && m.protocolMajor == protocolMajor && bytes.Equal(m.costs, costs) {
		return m, true
	}
	items, ok := decodeList(costs)
	// Conway preserves the exact parameter list, even an empty one. Plutigo
	// charges maxBound for each missing parameter, including CEK startup.
	// No CBOR item at all still means there is no model for the language.
	if !ok || (protocolMajor < 9 && len(items) == 0) {
		return nil, false
	}
	params := make([]int64, len(items))
	for i, item := range items {
		n, ok := item.(*data.Integer)
		if !ok || !n.Inner.IsInt64() {
			return nil, false
		}
		params[i] = n.Inner.Int64()
	}
	evalContext, err := cek.NewEvalContext(
		ledgerLanguages[language-1],
		cek.ProtoVersion{Major: uint(protocolMajor)},
		params,
	)
	if err != nil {
		return nil, false
	}
	model := &cachedModel{protocolMajor: protocolMajor, costs: costs, context: evalContext}
	slot.Store(model)
	return model, true
}

// decodeList decodes exactly one CBOR array of Data.
func decodeList(raw []byte) ([]data.PlutusData, bool) {
	value, err := data.Decode(raw)
	if err != nil {
		return nil, false
	}
	list, ok := value.(*data.List)
	if !ok {
		return nil, false
	}
	return list.Items(), true
}
