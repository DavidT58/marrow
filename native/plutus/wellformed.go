package main

import (
	"slices"
	"strings"

	"github.com/blinklabs-io/plutigo/builtin"
	"github.com/blinklabs-io/plutigo/syn"
)

// decoderLimits are the refusals of plutigo's own resource limits. The ledger
// has none of them.
var decoderLimits = []string{
	"input too large",
	"term nesting too deep",
	"constant type nesting too deep",
	"program has too many nodes",
	"too many constant list items",
	"too many term list items: limit is 524288",
	"byte array too large",
}

// vanRossemBounds are plutigo's constr field and constant type bounds. plutigo
// applies them at every protocol version, the ledger only from protocol 11
// (plutus-ledger-api maxBoundsByPV).
var vanRossemBounds = []string{
	"too many term list items: limit is 1024",
	"exceeds the maximum type header size",
}

// undecidable reports a decode error that the ledger might not make, so it must
// not become a verdict on the script.
func undecidable(err error, protocolMajor uint64) bool {
	in := func(part string) bool { return strings.Contains(err.Error(), part) }
	return slices.ContainsFunc(decoderLimits, in) ||
		protocolMajor < uint64(builtin.VanRossemProtoVersion) && slices.ContainsFunc(vanRossemBounds, in)
}

// disputed reports a constant type on which the reference releases disagree
// before protocol 11: plutus 1.36 (node 10.1) has no array and no value type,
// 1.45 (node 10.5) has no value type, and 1.71 admits both at every version.
func disputed(typ syn.Typ) bool {
	switch t := typ.(type) {
	case *syn.TArray, *syn.TValue:
		return true
	case *syn.TList:
		return disputed(t.Typ)
	case *syn.TPair:
		return disputed(t.First) || disputed(t.Second)
	default:
		return false
	}
}

// wellFormed is the ledger's phase-1 script check, plutus-ledger-api
// deserialiseScript, on the FLAT program inside the script's CBOR byte string.
// Nothing is evaluated.
func wellFormed(language uint32, protocolMajor uint64, program []byte) (status int32) {
	defer func() {
		if recover() != nil {
			status = scriptUndecided
		}
	}()
	if language < 1 || int(language) > len(ledgerLanguages) ||
		protocolMajor == 0 || protocolMajor > uint64(maxProtocolMajor) {
		return scriptUndecided
	}
	// The De Bruijn decoder checks the language, every builtin and every
	// constant against the context while decoding. Variable scopes are not
	// part of the check: the ledger finds a free variable only when it runs.
	_, info, err := syn.DecodeDeBruijnWithContextInfo(program, syn.ProgramContext{
		LedgerLanguage: ledgerLanguages[language-1],
		ProtocolMajor:  uint(protocolMajor),
	}, false)
	switch {
	case err != nil && undecidable(err, protocolMajor):
		return scriptUndecided
	case err != nil:
		return scriptMalformed
	case protocolMajor < uint64(builtin.VanRossemProtoVersion) &&
		slices.ContainsFunc(info.Constants, func(c *syn.Constant) bool { return disputed(c.Con.Typ()) }):
		return scriptUndecided
	default:
		return scriptWellFormed
	}
}
