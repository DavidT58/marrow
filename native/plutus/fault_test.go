package main

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"math"
	"reflect"
	"slices"
	"testing"

	"github.com/blinklabs-io/plutigo/builtin"
	"github.com/blinklabs-io/plutigo/cek"
	"github.com/blinklabs-io/plutigo/lang"
	"github.com/blinklabs-io/plutigo/syn"
)

// The reference fails this script. plutigo returns a plain error for it, and a node that takes
// that for a fault of its own evaluator stops.
func TestIllTypedMkConsIsAScriptFailure(t *testing.T) {
	v := loadVectors(t)
	r := v.request(t, v.find(t, "BI-consByteString-arg0-255-V3"))
	r.arguments = array(t)
	// [(force (builtin mkCons)) (con integer 1) (con (list bool) [])]
	program, err := hex.DecodeString("010000335740900125eb41")
	if err != nil {
		t.Fatal(err)
	}
	for language, since := range map[uint32]uint32{1: 5, 2: 7, 3: 9} {
		for protocol := since; protocol <= 11; protocol++ {
			r.language, r.protocolMajor, r.program = language, protocol, program
			r.costs = costArray(t, v.CostModels[fmt.Sprint(language)])
			if got := evaluate(r); got.status != statusScriptFailure || got.used.Cpu == 0 {
				t.Errorf("V%d at %d: status %d, used %d", language, protocol, got.status, got.used.Cpu)
			}
		}
	}
}

// Every builtin applied to every kind of value, in each position, ends in a result, a script
// failure or an exhausted budget. No argument makes a fault of the evaluator.
func TestNoBuiltinArgumentFaultsTheEvaluator(t *testing.T) {
	var values []syn.Term[syn.DeBruijn]
	kinds := []string{
		"(con integer 1)", "(con bytestring #00)", `(con string "a")`, "(con unit ())", "(con bool True)",
		"(con (list integer) [1])", "(con (list bool) [])", "(con (list data) [])",
		"(con (list (pair data data)) [])", "(con (pair integer integer) (1, 2))", "(con data (I 1))",
		"(con data (List []))", "(con (array integer) [1])", "(con value [])", "(lam x x)",
		"(delay (con unit ()))", "(constr 0)",
	}
	for _, kind := range kinds {
		named, err := syn.Parse("(program 1.1.0 " + kind + ")")
		if err != nil {
			t.Fatal(kind, err)
		}
		program, err := syn.NameToDeBruijn(named)
		if err != nil {
			t.Fatal(kind, err)
		}
		values = append(values, program.Term)
	}
	v := loadVectors(t)
	r := v.request(t, v.find(t, "BI-consByteString-arg0-255-V3"))
	r.arguments, r.budget = array(t), cek.ExBudget{Cpu: math.MaxInt64, Mem: math.MaxInt64}
	faults := 0
	for tag := range builtin.MaxDefaultFunction + 1 {
		function := builtin.DefaultFunction(tag)
		var head syn.Term[syn.DeBruijn] = &syn.Builtin{DefaultFunction: function}
		for range function.ForceCount() {
			head = &syn.Force[syn.DeBruijn]{Term: head}
		}
		arity := int(function.Arity())
		arguments := make([]int, arity)
		apply := func() {
			term := head
			for _, kind := range arguments {
				term = &syn.Apply[syn.DeBruijn]{Function: term, Argument: values[kind]}
			}
			program, err := syn.Encode[syn.DeBruijn](&syn.Program[syn.DeBruijn]{
				Version: lang.LanguageVersion{1, 1, 0}, Term: term,
			})
			if err != nil {
				t.Fatal(err)
			}
			r.program = program
			if got := evaluate(r); got.status == statusEngineFault || got.status == statusInterrupted {
				t.Errorf("%s %v: status %d", function, arguments, got.status)
				if faults++; faults == 20 {
					t.FailNow()
				}
			}
		}
		// All combinations up to three arguments; beyond that each position in turn.
		if arity <= 3 {
			var each func(int)
			each = func(at int) {
				if at == arity {
					apply()
					return
				}
				for kind := range values {
					arguments[at] = kind
					each(at + 1)
				}
			}
			each(0)
			continue
		}
		for at := range arity {
			for kind := range values {
				clear(arguments)
				arguments[at] = kind
				apply()
			}
		}
	}
}

// prepared writes private fields of plutigo by reflection, which is reviewed for v0.13.5. After
// a change of this list, read RunPreparedScriptContext again.
func TestPreparedProgramHasTheReviewedFields(t *testing.T) {
	var fields []string
	for i, program := 0, reflect.TypeFor[cek.PreparedProgram](); i < program.NumField(); i++ {
		fields = append(fields, program.Field(i).Name)
	}
	want := []string{"term", "version", "validated", "fullScope", "usage", "retainedBytes"}
	if !slices.Equal(fields, want) {
		t.Fatalf("PreparedProgram fields %v, reviewed %v", fields, want)
	}
}

// plutigo's structure walk refuses more than 1,000,000 terms; a prepared program skips it.
// TestDeepProgramsRun covers its depth limit, TestVersionAndScopeBeforeRunning the scope check.
func TestProgramPastTheTermLimitRuns(t *testing.T) {
	unit := &syn.Constant{Con: &syn.Unit{}}
	fields := slices.Repeat([]syn.Term[syn.DeBruijn]{unit}, 1_100_000)
	program, err := syn.Encode[syn.DeBruijn](&syn.Program[syn.DeBruijn]{
		Version: lang.LanguageVersion{1, 1, 0},
		Term: &syn.Apply[syn.DeBruijn]{
			Function: &syn.Lambda[syn.DeBruijn]{Body: unit},
			Argument: &syn.Delay[syn.DeBruijn]{Term: &syn.Constr[syn.DeBruijn]{Fields: fields}},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	v := loadVectors(t)
	r := v.request(t, v.find(t, "BI-consByteString-arg0-255-V3"))
	r.program, r.arguments, r.protocolMajor = program, array(t), 10
	if got := evaluate(r); got.status != statusOK {
		t.Fatalf("status %d", got.status)
	}
}

// A flood of faults writes a bounded log that still holds what reproduces one.
func TestFaultLogIsBounded(t *testing.T) {
	var out bytes.Buffer
	saved := faultLog.out
	faultLog.out, faultLog.lines = &out, 0
	defer func() { faultLog.out, faultLog.lines = saved, 0 }()
	program := bytes.Repeat([]byte{0xab}, 1<<20)
	for range 100 {
		logFault("evaluation", "cause", program)
	}
	if n := out.Len(); n < 2*maxLoggedProgram || n > maxFaultsLogged*(2*maxLoggedProgram+16<<10) {
		t.Fatalf("logged %d bytes", n)
	}
}
