package main

import (
	"bytes"
	"compress/gzip"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

type nodeScript struct {
	ID      string `json:"id"`
	Lang    string `json:"lang"`
	Flat    string `json:"flat"`
	Outcome string `json:"outcome"`
}

func (s nodeScript) parts(t *testing.T) (uint32, []byte) {
	t.Helper()
	program, err := hex.DecodeString(s.Flat)
	if err != nil {
		t.Fatal(err)
	}
	return map[string]uint32{"V1": 1, "V2": 2, "V3": 3}[s.Lang], program
}

// nodeCorpus is every script that the pinned plutigo module records from
// cardano-node 11.1.3 at protocol 11.
func nodeCorpus(t *testing.T) []nodeScript {
	t.Helper()
	dir, err := exec.Command("go", "list", "-mod=readonly", "-m", "-f", "{{.Dir}}",
		"github.com/blinklabs-io/plutigo").Output()
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(filepath.Join(strings.TrimSpace(string(dir)), "cek/testdata/node_ground_truth_pv11.json.gz"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	zr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	var corpus struct {
		ProtocolMajor uint64       `json:"protocolMajor"`
		Scripts       []nodeScript `json:"scripts"`
	}
	if err := json.NewDecoder(zr).Decode(&corpus); err != nil {
		t.Fatal(err)
	}
	if corpus.ProtocolMajor != 11 || len(corpus.Scripts) < 1000 {
		t.Fatalf("unexpected corpus: protocol %d, %d scripts", corpus.ProtocolMajor, len(corpus.Scripts))
	}
	return corpus.Scripts
}

// The ledger refuses to deserialise a phase1-reject script; it admitted all
// others, whatever happened when they ran.
func TestScriptCheckMatchesNodeCorpus(t *testing.T) {
	for _, s := range nodeCorpus(t) {
		language, program := s.parts(t)
		want := scriptWellFormed
		if s.Outcome == "phase1-reject" {
			want = scriptMalformed
		}
		if got := wellFormed(language, 11, program); got != want {
			t.Errorf("%s: check %d, node outcome %s", s.ID, got, s.Outcome)
		}
	}
}

// builtinProgram is (program 1.0.0 (builtin tag)): the term tag 7 in 4 bits, the
// builtin tag in 7 bits and the filler 00001.
func builtinProgram(tag int) []byte {
	term := uint16(7<<12 | tag<<5 | 1)
	return []byte{1, 0, 0, byte(term >> 8), byte(term)}
}

// Every FLAT builtin tag, in every language at every protocol version, against
// the reference tables (testdata/availability.py).
func TestScriptCheckMatchesReferenceAvailability(t *testing.T) {
	raw, err := os.ReadFile("testdata/availability.json")
	if err != nil {
		t.Fatal(err)
	}
	var table struct {
		Languages map[string][]uint64 `json:"languages"`
	}
	if err := json.Unmarshal(raw, &table); err != nil {
		t.Fatal(err)
	}
	for language := uint32(1); language <= 3; language++ {
		from := table.Languages[fmt.Sprint(language)]
		if len(from) == 0 {
			t.Fatalf("no table for language %d", language)
		}
		for tag := range 1 << 7 {
			for protocol := uint64(1); protocol <= 11; protocol++ {
				want := scriptMalformed
				if tag < len(from) && from[tag] != 0 && protocol >= from[tag] {
					want = scriptWellFormed
				}
				if got := wellFormed(language, protocol, builtinProgram(tag)); got != want {
					t.Errorf("builtin %d V%d protocol %d: check %d, reference %d",
						tag, language, protocol, got, want)
				}
			}
		}
	}
}

func TestScriptCheckLeavesDisputedAndLimitedScriptsUndecided(t *testing.T) {
	corpus := nodeCorpus(t)
	expect := func(name string, language uint32, protocol uint64, program []byte, want int32) {
		t.Helper()
		if got := wellFormed(language, protocol, program); got != want {
			t.Errorf("%s protocol %d: check %d, want %d", name, protocol, got, want)
		}
	}

	// The ledger has the constr field and type size bounds from protocol 11.
	for _, id := range []string{"P-C4-constr-1025-fields", "P-C2-type-33-tags"} {
		i := slices.IndexFunc(corpus, func(s nodeScript) bool { return s.ID == id })
		if i < 0 {
			t.Fatalf("no node script %s", id)
		}
		language, program := corpus[i].parts(t)
		expect(id, language, 11, program, scriptMalformed)
		expect(id, language, 10, program, scriptUndecided)
	}
	// Constant types that node 10 releases do not all have.
	for _, constant := range []string{
		"(con (array integer) [])", "(con value [])",
		"(con (list (array integer)) [])", "(con (pair value unit) ([], ()))",
	} {
		program := flat(t, "(program 1.1.0 "+constant+")")
		expect(constant, 3, 11, program, scriptWellFormed)
		expect(constant, 3, 10, program, scriptUndecided)
	}
	// Calls outside the known rules.
	unit := flat(t, "(program 1.1.0 (con unit ()))")
	for _, language := range []uint32{0, 4} {
		expect(fmt.Sprintf("language %d", language), language, 11, unit, scriptUndecided)
	}
	for _, protocol := range []uint64{0, 12, 1<<32 + 11} {
		expect("unknown protocol", 3, protocol, unit, scriptUndecided)
	}

	// 100002 nested delays around (error): the ledger admits it, but it is past
	// this decoder's depth limit. Each byte holds two delay tags (0001).
	deep := slices.Concat([]byte{1, 1, 0}, bytes.Repeat([]byte{0x11}, 50_001), []byte{0x61})
	expect("deep", 3, 11, deep, scriptUndecided)
	v := loadVectors(t)
	req := v.request(t, v.find(t, "BI-consByteString-arg0-255-V3"))
	req.program = deep
	if got := evaluate(req); got.status != statusEngineFault {
		t.Errorf("evaluating past the decoder limit: status %d, want %d", got.status, statusEngineFault)
	}
}
