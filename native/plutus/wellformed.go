package main

import (
	"math"

	"github.com/blinklabs-io/plutigo/lang"
)

// The ledger's script rules of the three plutus releases that the pinned nodes run: 1.36
// (node 10.1.4), 1.45 (10.4.1 and 10.5.3) and 1.71 (11.2.4). Sources: plutus-ledger-api
// Common/SerialisedScript.hs (deserialiseScript), Common/Versions.hs and Common/Eval.hs
// (mkTermToEvaluate).

// languageSince is the first protocol version of PlutusV1, V2 and V3.
var languageSince = [3]uint64{5, 7, 9}

// Van Rossem is protocol 11. Only plutus 1.71 bounds constr fields and constant types from it
// (maxBoundsByPV).
const (
	vanRossem       = 11
	maxConstrFields = 1024
	maxTypeTags     = 32
)

// rules are how one release reads the scripts of one ledger language at one protocol version.
type rules struct {
	release  uint32
	language uint32
	protocol uint64
}

func newRules(release, language uint32, protocol uint64) (rules, bool) {
	known := release == release136 || release == release145 || release == release171
	return rules{release, language, protocol}, known && language >= 1 && language <= 3
}

func (r rules) bounded() bool {
	return r.release == release171 && r.protocol >= vanRossem
}

// allows reports whether the language may use the builtin of this FLAT tag
// (builtinsAvailableIn). A tag that the release does not know is never allowed.
func (r rules) allows(tag byte) bool {
	// plutus 1.71 gives every language each released builtin from van Rossem.
	rossem := uint64(math.MaxUint64)
	if r.release == release171 {
		rossem = vanRossem
	}
	var since [3]uint64 // of V1, V2 and V3
	switch {
	case tag <= 50:
		since = languageSince
	case tag == 51: // serialiseData
		since = [3]uint64{rossem, 7, 9}
	case tag <= 53: // secp256k1
		since = [3]uint64{rossem, 8, 9}
	case tag <= 72: // BLS12-381, Keccak and Blake2b-224
		since = [3]uint64{rossem, rossem, 9}
	case tag <= 74: // integers from and to byte strings
		since = [3]uint64{rossem, 10, 9}
	case tag <= 86: // bit operations and Ripemd-160
		since = [3]uint64{rossem, rossem, 10}
	case tag <= 100: // expModInteger, arrays, multi-scalar multiplication and Value
		since = [3]uint64{rossem, rossem, rossem}
	default: // 101 to 105 of plutus 1.71 are not released yet
		return false
	}
	return r.protocol >= since[r.language-1]
}

// runs reports whether the language executes a program of this UPLC version. The reference
// checks it when the script runs, not when it is stored.
func (r rules) runs(version lang.LanguageVersion) bool {
	return version == lang.LanguageVersion{1, 0, 0} ||
		version == lang.LanguageVersion{1, 1, 0} &&
			(r.language == 3 || r.release == release171 && r.protocol >= vanRossem)
}

// wellFormed is the ledger's phase-1 check of the FLAT program inside a script's CBOR byte
// string. Nothing is evaluated. Undecided means a call that no pinned node makes (another
// release or language, or a protocol version above maxProtocolMajor) or a fault of this
// library; it is never a verdict on the script.
func wellFormed(release, language uint32, protocolMajor uint64, program []byte) (status int32) {
	defer func() {
		if r := recover(); r != nil {
			logFault("script check", r, program)
			status = scriptUndecided
		}
	}()
	r, ok := newRules(release, language, protocolMajor)
	if !ok || protocolMajor == 0 || protocolMajor > uint64(maxProtocolMajor) {
		return scriptUndecided
	}
	d := decoder{rules: r, data: program}
	if _, _, ok := d.script(); !ok {
		return scriptMalformed
	}
	return scriptWellFormed
}
