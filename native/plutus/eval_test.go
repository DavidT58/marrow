package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"math/big"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/blinklabs-io/plutigo/cek"
	"github.com/blinklabs-io/plutigo/data"
	"github.com/blinklabs-io/plutigo/lang"
	"github.com/blinklabs-io/plutigo/syn"
)

// vectors are outcomes recorded from a real cardano-node; see testdata/node_pv11.jq.
type vectors struct {
	ProtocolMajor uint32             `json:"protocolMajor"`
	CostModels    map[string][]int64 `json:"costModels"`
	Cases         []vectorCase       `json:"cases"`
}

type vectorCase struct {
	ID         string `json:"id"`
	Language   uint32 `json:"language"`
	Args       int    `json:"args"`
	Flat       string `json:"flat"`
	CPU        int64  `json:"cpu"`
	Memory     int64  `json:"memory"`
	Status     int32  `json:"status"`
	UsedCPU    *int64 `json:"usedCpu"`
	UsedMemory *int64 `json:"usedMemory"`
}

func loadVectors(t testing.TB) vectors {
	t.Helper()
	raw, err := os.ReadFile("testdata/node_pv11.json")
	if err != nil {
		t.Fatal(err)
	}
	var v vectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func (v vectors) find(t testing.TB, id string) vectorCase {
	t.Helper()
	i := slices.IndexFunc(v.Cases, func(c vectorCase) bool { return c.ID == id })
	if i < 0 {
		t.Fatalf("no vector %s", id)
	}
	return v.Cases[i]
}

// request is the call Blood would make for a vector.
func (v vectors) request(t testing.TB, c vectorCase) request {
	t.Helper()
	program, err := hex.DecodeString(c.Flat)
	if err != nil {
		t.Fatal(err)
	}
	// The vector scripts ignore their arguments.
	args := make([]data.PlutusData, c.Args)
	for i := range args {
		args[i] = data.NewConstr(0)
	}
	return request{
		language:      c.Language,
		protocolMajor: v.ProtocolMajor,
		program:       program,
		arguments:     array(t, args...),
		costs:         costArray(t, v.CostModels[fmt.Sprint(c.Language)]),
		budget:        cek.ExBudget{Cpu: c.CPU, Mem: c.Memory},
		timeoutMs:     10_000,
	}
}

func array(t testing.TB, items ...data.PlutusData) []byte {
	t.Helper()
	raw, err := data.Encode(data.NewListDefIndef(false, items...))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func costArray(t testing.TB, costs []int64) []byte {
	t.Helper()
	items := make([]data.PlutusData, len(costs))
	for i, c := range costs {
		items[i] = data.NewInteger(big.NewInt(c))
	}
	return array(t, items...)
}

func flat(t testing.TB, source string) []byte {
	t.Helper()
	named, err := syn.Parse(source)
	if err != nil {
		t.Fatal(err)
	}
	program, err := syn.NameToDeBruijn(named)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := syn.Encode[syn.DeBruijn](program)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestNodeVectors(t *testing.T) {
	v := loadVectors(t)
	for _, c := range v.Cases {
		t.Run(c.ID, func(t *testing.T) {
			t.Parallel()
			got := evaluate(v.request(t, c))
			if got.status != c.Status {
				t.Fatalf("status %d, node %d", got.status, c.Status)
			}
			if c.UsedCPU != nil && (got.used != cek.ExBudget{Cpu: *c.UsedCPU, Mem: *c.UsedMemory}) {
				t.Fatalf("used cpu=%d mem=%d, node cpu=%d mem=%d", got.used.Cpu, got.used.Mem, *c.UsedCPU, *c.UsedMemory)
			}
		})
	}
}

func TestRefusals(t *testing.T) {
	v := loadVectors(t)
	ok := v.find(t, "BI-consByteString-arg0-255-V3")
	v3 := v.CostModels["3"]
	startup := slices.Index(lang.CostModelParamNamesV3, "cekStartupCost-exBudgetCPU")
	negative := slices.Clone(v3)
	negative[startup] = -1

	for _, tc := range []struct {
		name string
		edit func(*request)
		want int32
	}{
		{"no cost model", func(r *request) { r.costs = nil }, statusBadCostModel},
		{"cost model not an array", func(r *request) { r.costs = []byte{0x01} }, statusBadCostModel},
		{"cost model null", func(r *request) { r.costs = []byte{0x81, 0xf6} }, statusBadCostModel},
		{"cost model float", func(r *request) { r.costs = []byte{0x81, 0xfa, 0x3f, 0x80, 0, 0} }, statusBadCostModel},
		{"cost model above int64", func(r *request) { r.costs = []byte{0x81, 0x1b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff} }, statusBadCostModel},
		{"cost model trailing byte", func(r *request) { r.costs = append(costArray(t, v3), 0) }, statusBadCostModel},
		{"negative step cost", func(r *request) { r.costs = costArray(t, negative) }, statusBadCostModel},
		{"language 0", func(r *request) { r.language = 0 }, statusMalformedInput},
		{"language 4", func(r *request) { r.language = 4 }, statusMalformedInput},
		{"protocol 0", func(r *request) { r.protocolMajor = 0 }, statusMalformedInput},
		{"V3 before Conway", func(r *request) { r.protocolMajor = 8 }, statusMalformedInput},
		{"unknown protocol", func(r *request) { r.protocolMajor = 13 }, statusEngineFault},
		{"negative cpu", func(r *request) { r.budget.Cpu = -1 }, statusMalformedInput},
		{"negative memory", func(r *request) { r.budget.Mem = -1 }, statusMalformedInput},
		{"negative timeout", func(r *request) { r.timeoutMs = -1 }, statusMalformedInput},
		{"canceled", func(r *request) { r.timeoutMs = 0 }, statusInterrupted},
		{"no arguments bytes", func(r *request) { r.arguments = nil }, statusMalformedInput},
		{"arguments not an array", func(r *request) { r.arguments = []byte{0xd8, 0x79, 0x80} }, statusMalformedInput},
		{"arguments trailing byte", func(r *request) { r.arguments = append(array(t), 0) }, statusMalformedInput},
		{"no program", func(r *request) { r.program = nil }, statusMalformedInput},
		{"truncated program", func(r *request) { r.program = r.program[:len(r.program)-2] }, statusMalformedInput},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := v.request(t, ok)
			tc.edit(&r)
			if got := evaluate(r); got != (verdict{status: tc.want}) {
				t.Fatalf("got %+v, want status %d and no units", got, tc.want)
			}
		})
	}
}

func TestConwayEmptyModel(t *testing.T) {
	v := loadVectors(t)
	r := v.request(t, v.find(t, "BI-consByteString-arg0-255-V3"))
	r.program = flat(t, `(program 1.1.0 (con unit ()))`)
	r.arguments = array(t)
	r.costs = []byte{0x80}
	r.protocolMajor = 9
	want := verdict{status: statusBudgetExhausted, used: cek.ExBudget{Cpu: math.MaxInt64, Mem: math.MaxInt64}}
	if got := evaluate(r); got != want {
		t.Fatalf("got %+v for an empty Conway model, want %+v", got, want)
	}
	r.language, r.protocolMajor = 2, 8
	if got := evaluate(r); got != (verdict{status: statusBadCostModel}) {
		t.Fatalf("got %+v for an empty Babbage model", got)
	}
}

// A zero budget is a real budget, not a request for a default one: the
// machine stops at its startup charge, which the model sets to 100/100.
func TestZeroBudgetIsNotReplaced(t *testing.T) {
	v := loadVectors(t)
	r := v.request(t, v.find(t, "BI-consByteString-arg0-255-V3"))
	r.budget = cek.ExBudget{}
	want := verdict{status: statusBudgetExhausted, used: cek.ExBudget{Cpu: 100, Mem: 100}}
	if got := evaluate(r); got != want {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

func TestArgumentsApplyInOrderAndV3MustReturnUnit(t *testing.T) {
	v := loadVectors(t)
	// Fails unless first - second == 1.
	difference := flat(t, `(program 1.0.0 (lam a (lam b (force
		[ [ [ (force (builtin ifThenElse))
		      [ [ (builtin equalsInteger)
		          [ [ (builtin subtractInteger) [ (builtin unIData) a ] ] [ (builtin unIData) b ] ] ]
		        (con integer 1) ] ]
		    (delay (con unit ())) ]
		  (delay (error)) ]))))`)
	integer := func(n int64) data.PlutusData { return data.NewInteger(big.NewInt(n)) }
	number := flat(t, `(program 1.0.0 (lam ctx (con integer 1)))`)

	for _, tc := range []struct {
		name      string
		language  uint32
		program   []byte
		arguments []byte
		want      int32
	}{
		{"V2 in order", 2, difference, array(t, integer(43), integer(42)), statusOK},
		{"V2 swapped", 2, difference, array(t, integer(42), integer(43)), statusScriptFailure},
		{"V2 ignores the result", 2, number, array(t, integer(0)), statusOK},
		{"V3 needs unit", 3, number, array(t, integer(0)), statusScriptFailure},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := evaluate(request{
				language:      tc.language,
				protocolMajor: v.ProtocolMajor,
				program:       tc.program,
				arguments:     tc.arguments,
				costs:         costArray(t, v.CostModels[fmt.Sprint(tc.language)]),
				budget:        cek.ExBudget{Cpu: 10_000_000_000, Mem: 14_000_000},
				timeoutMs:     10_000,
			})
			if got.status != tc.want {
				t.Fatalf("status %d, want %d", got.status, tc.want)
			}
		})
	}
}

func TestTimeLimitInterruptsAndBudgetStillWins(t *testing.T) {
	v := loadVectors(t)
	loop := request{
		language:      3,
		protocolMajor: v.ProtocolMajor,
		program:       flat(t, `(program 1.0.0 [ (lam x [ x x ]) (lam x [ x x ]) ])`),
		arguments:     array(t),
		costs:         costArray(t, v.CostModels["3"]),
		budget:        cek.ExBudget{Cpu: math.MaxInt64, Mem: math.MaxInt64},
		timeoutMs:     50,
	}
	start := time.Now()
	if got := evaluate(loop); got != (verdict{status: statusInterrupted}) {
		t.Fatalf("got %+v, want interrupted and no units", got)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("interrupted after %v", elapsed)
	}
	loop.budget = cek.ExBudget{Cpu: 10_000_000_000, Mem: 14_000_000}
	loop.timeoutMs = math.MaxInt64
	if got := evaluate(loop); got.status != statusBudgetExhausted {
		t.Fatalf("status %d, want budget exhausted", got.status)
	}
}

// The cached context must follow the model and the protocol version of each call.
func TestCachedModelFollowsEveryCall(t *testing.T) {
	v := loadVectors(t)
	text := request{
		language:      2,
		protocolMajor: v.ProtocolMajor,
		program:       flat(t, `(program 1.0.0 (lam ctx [ (builtin encodeUtf8) (con string "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa") ]))`),
		arguments:     array(t, data.NewConstr(0)),
		costs:         costArray(t, v.CostModels["2"]),
		budget:        cek.ExBudget{Cpu: 10_000_000_000, Mem: 14_000_000},
		timeoutMs:     10_000,
	}
	first := evaluate(text)
	if first.status != statusOK {
		t.Fatalf("status %d", first.status)
	}

	startup := slices.Index(lang.CostModelParamNamesV2, "cekStartupCost-exBudgetCPU")
	dearer := slices.Clone(v.CostModels["2"])
	dearer[startup] += 7
	changed := text
	changed.costs = costArray(t, dearer)
	if got := evaluate(changed); got.used.Cpu != first.used.Cpu+7 {
		t.Fatalf("new model: used cpu %d, want %d", got.used.Cpu, first.used.Cpu+7)
	}

	// Protocol 10 sizes text by characters, protocol 11 by UTF-8 bytes / 4.
	older := text
	older.protocolMajor = 10
	if got := evaluate(older); got.status != statusOK || got.used == first.used {
		t.Fatalf("protocol 10: %+v, same units as protocol 11 %+v", got, first)
	}
	if got := evaluate(text); got != first {
		t.Fatalf("back to the first call: %+v, want %+v", got, first)
	}
}

func TestClassify(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want int32
	}{
		{&cek.ScriptError{Code: cek.ErrCodeExplicitError}, statusScriptFailure},
		{&cek.BudgetError{Code: cek.ErrCodeBudgetExhausted}, statusBudgetExhausted},
		{context.Canceled, statusInterrupted},
		{fmt.Errorf("builtin: %w", context.DeadlineExceeded), statusInterrupted},
		{&cek.InternalError{Code: cek.ErrCodeInternalError}, statusEngineFault},
		{errors.New("unclassified"), statusEngineFault},
	} {
		if got := classify(tc.err, lang.LanguageVersionV3, false); got != tc.want {
			t.Errorf("%T %v: status %d, want %d", tc.err, tc.err, got, tc.want)
		}
	}
}

func BenchmarkEvaluate(b *testing.B) {
	v := loadVectors(b)
	r := v.request(b, v.find(b, "B-mixv1-exact"))
	b.ReportAllocs()
	for b.Loop() {
		if got := evaluate(r); got.status != statusOK {
			b.Fatalf("status %d", got.status)
		}
	}
}
