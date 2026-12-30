package main

import (
	"bytes"
	"context"
	"errors"
	"math"
	"sync/atomic"
	"time"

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
	// A panic in a decoder or the cost model must not take down the host
	// process. The machine reports its own panics as InternalError.
	defer func() {
		if recover() != nil {
			res = verdict{status: statusEngineFault}
		}
	}()

	if req.language < 1 || int(req.language) > len(ledgerLanguages) ||
		req.protocolMajor == 0 || req.budget.Cpu < 0 || req.budget.Mem < 0 ||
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
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()

	evalContext, ok := evalContextFor(req.language, req.protocolMajor, req.costs)
	if !ok {
		return verdict{status: statusBadCostModel}
	}
	arguments, ok := decodeList(req.arguments)
	if !ok {
		return verdict{status: statusMalformedInput}
	}
	version := ledgerLanguages[req.language-1]
	programContext := syn.ProgramContext{LedgerLanguage: version, ProtocolMajor: uint(req.protocolMajor)}
	// Decoding applies the ledger's phase-1 rules: the language and every
	// builtin must exist at this protocol version. See wellFormed for the
	// decoder limits that must not become a verdict.
	program, err := cek.PrepareProgram(req.program, programContext)
	if err != nil {
		if undecidable(err, uint64(req.protocolMajor)) {
			return verdict{status: statusEngineFault}
		}
		return verdict{status: statusMalformedInput}
	}
	// The ledger checks the UPLC version at execution time: phase 2.
	if syn.ValidateTermVersionForExecution(program.Version(), programContext) != nil {
		return verdict{status: statusScriptFailure}
	}

	machine := cek.NewMachine[syn.DeBruijn](version, cek.DefaultSlippage, evalContext)
	machine.ExBudget = req.budget
	resultIsUnit, err := cek.RunPreparedScriptContext(ctx, machine, program, arguments...)
	status := classify(err, version, resultIsUnit)
	if status == statusInterrupted || status == statusEngineFault {
		return verdict{status: status}
	}
	return verdict{status: status, used: req.budget.Sub(&machine.ExBudget)}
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
	case cek.IsScriptError(err), cek.IsTypeError(err), cek.IsBuiltinError(err):
		return statusScriptFailure
	default:
		return statusEngineFault
	}
}

// cachedModel is the last cost model context of a language. The protocol
// changes its cost models rarely, so most calls reuse it.
type cachedModel struct {
	protocolMajor uint32
	costs         []byte
	context       *cek.EvalContext
}

var modelCache [len(ledgerLanguages)]atomic.Pointer[cachedModel]

// evalContextFor builds the evaluation context from exactly the given model,
// or returns false. It never substitutes a default model.
func evalContextFor(language, protocolMajor uint32, costs []byte) (*cek.EvalContext, bool) {
	slot := &modelCache[language-1]
	if m := slot.Load(); m != nil && m.protocolMajor == protocolMajor && bytes.Equal(m.costs, costs) {
		return m.context, true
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
	slot.Store(&cachedModel{protocolMajor: protocolMajor, costs: costs, context: evalContext})
	return evalContext, true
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
