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

var releases = map[string]uint32{"136": release136, "145": release145, "171": release171}

type nodeScript struct {
	ID      string `json:"id"`
	Lang    string `json:"lang"`
	Flat    string `json:"flat"`
	Outcome string `json:"outcome"`
}

func (s nodeScript) parts(t testing.TB) (uint32, []byte) {
	t.Helper()
	program, err := hex.DecodeString(s.Flat)
	if err != nil {
		t.Fatal(err)
	}
	return map[string]uint32{"V1": 1, "V2": 2, "V3": 3}[s.Lang], program
}

// nodeCorpus is every script that the pinned plutigo module records from
// cardano-node 11.1.3 at protocol 11.
func nodeCorpus(t testing.TB) []nodeScript {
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

// releaseCase is a program of fixtures/plutus/releases.json: what each release's official
// uplc decodes. uplc checks neither protocol versions nor bounds.
type releaseCase struct {
	Name    string          `json:"name"`
	Flat    string          `json:"flat"`
	Decodes map[string]bool `json:"decodes"`
}

func releaseCases(t testing.TB) []releaseCase {
	t.Helper()
	raw, err := os.ReadFile("../../fixtures/plutus/releases.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Cases []releaseCase `json:"cases"`
	}
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatal(err)
	}
	if len(fixture.Cases) < 60 {
		t.Fatalf("only %d release cases", len(fixture.Cases))
	}
	return fixture.Cases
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
		if got := wellFormed(release171, language, 11, program); got != want {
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

// Every FLAT builtin tag, for every release, language and protocol version, against
// the reference tables (testdata/availability.py).
func TestScriptCheckMatchesReferenceAvailability(t *testing.T) {
	raw, err := os.ReadFile("testdata/availability.json")
	if err != nil {
		t.Fatal(err)
	}
	var table struct {
		Releases map[string]map[string][]uint64 `json:"releases"`
	}
	if err := json.Unmarshal(raw, &table); err != nil {
		t.Fatal(err)
	}
	for name, release := range releases {
		for language := uint32(1); language <= 3; language++ {
			from := table.Releases[name][fmt.Sprint(language)]
			if len(from) == 0 {
				t.Fatalf("no table for release %s language %d", name, language)
			}
			for tag := range 1 << 7 {
				for protocol := uint64(1); protocol <= 11; protocol++ {
					want := scriptMalformed
					if tag < len(from) && from[tag] != 0 && protocol >= from[tag] {
						want = scriptWellFormed
					}
					if got := wellFormed(release, language, protocol, builtinProgram(tag)); got != want {
						t.Errorf("builtin %d release %s V%d protocol %d: check %d, reference %d",
							tag, name, language, protocol, got, want)
					}
				}
			}
		}
	}
}

// Programs where the decoders of the releases differ, or that are rare, in the check and in
// the decoder that builds the term to evaluate.
func TestScriptCheckMatchesReleaseDecoders(t *testing.T) {
	for _, c := range releaseCases(t) {
		program, err := hex.DecodeString(c.Flat)
		if err != nil {
			t.Fatal(err)
		}
		for name, release := range releases {
			want := scriptMalformed
			if c.Decodes[name] {
				want = scriptWellFormed
			}
			if got := wellFormed(release, 3, 10, program); got != want {
				t.Errorf("%s, release %s: check %d, uplc %v", c.Name, name, got, c.Decodes[name])
			}
			r, _ := newRules(release, 3, 10)
			d := decoder{rules: r, data: program, build: true}
			if _, _, ok := d.script(); ok != c.Decodes[name] {
				t.Errorf("%s, release %s: decoded to evaluate %v, uplc %v", c.Name, name, ok, c.Decodes[name])
			}
		}
	}
}

// Only plutus 1.71 bounds constr fields and constant types, from protocol 11.
func TestScriptCheckBoundsOnlyNewReleaseAfterVanRossem(t *testing.T) {
	corpus := nodeCorpus(t)
	for _, id := range []string{"P-C4-constr-1025-fields", "P-C2-type-33-tags"} {
		i := slices.IndexFunc(corpus, func(s nodeScript) bool { return s.ID == id })
		if i < 0 {
			t.Fatalf("no node script %s", id)
		}
		language, program := corpus[i].parts(t)
		for _, tc := range []struct {
			release  uint32
			protocol uint64
			want     int32
		}{
			{release171, 11, scriptMalformed}, {release171, 10, scriptWellFormed},
			{release145, 10, scriptWellFormed}, {release136, 10, scriptWellFormed},
		} {
			if got := wellFormed(tc.release, language, tc.protocol, program); got != tc.want {
				t.Errorf("%s release %d protocol %d: check %d, want %d", id, tc.release, tc.protocol, got, tc.want)
			}
		}
	}
}

// No limit of this library decides: a nesting far past any script of a 16 KiB transaction.
func TestScriptCheckHasNoDepthLimit(t *testing.T) {
	// 100002 nested delays around (error); each byte holds two delay tags (0001).
	deep := slices.Concat([]byte{1, 1, 0}, bytes.Repeat([]byte{0x11}, 50_001), []byte{0x61})
	for name, release := range releases {
		if got := wellFormed(release, 3, 10, deep); got != scriptWellFormed {
			t.Errorf("release %s: check %d", name, got)
		}
	}
}

// Calls that no pinned node makes get no verdict.
func TestScriptCheckRefusesUnknownCalls(t *testing.T) {
	unit := flat(t, "(program 1.1.0 (con unit ()))")
	for _, tc := range []struct {
		release, language uint32
		protocol          uint64
	}{
		{0, 3, 11}, {release171, 0, 11}, {release171, 4, 11},
		{release171, 3, 0}, {release171, 3, 12}, {release171, 3, 1<<32 + 11},
	} {
		if got := wellFormed(tc.release, tc.language, tc.protocol, unit); got != scriptUndecided {
			t.Errorf("release %d language %d protocol %d: check %d", tc.release, tc.language, tc.protocol, got)
		}
	}
}
