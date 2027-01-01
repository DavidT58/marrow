package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha512"
	"fmt"
	"maps"
	"math"
	"math/big"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/blinklabs-io/plutigo/cek"
	"github.com/blinklabs-io/plutigo/data"
	"github.com/blinklabs-io/plutigo/syn"
	bls12381 "github.com/consensys/gnark-crypto/ecc/bls12-381"
)

// The fixes of plutigo.patch. tests/plutus_builtins.py compares the whole set with the official
// uplc; these keep each fix in the Go tests.

// unit returns a script of PlutusV3 that succeeds only if condition is True.
func unit(t testing.TB, condition string) []byte {
	t.Helper()
	return flat(t, "(program 1.1.0 (force [(force (builtin ifThenElse)) "+condition+
		" (delay (con unit ())) (delay (error))]))")
}

func edgeRequest(t testing.TB) request {
	t.Helper()
	v := loadVectors(t)
	r := v.request(t, v.find(t, "BI-consByteString-arg0-255-V3"))
	r.arguments, r.budget = array(t), cek.ExBudget{Cpu: math.MaxInt64, Mem: math.MaxInt64}
	return r
}

// The byte builtins that work in words agree with their definition bit by bit, at every
// length and shift.
func TestByteBuiltinsMatchTheirDefinition(t *testing.T) {
	rng := rand.New(rand.NewPCG(1, 2))
	r := edgeRequest(t)
	random := func(n int) []byte {
		out := make([]byte, n)
		for i := range out {
			if rng.IntN(4) != 0 { // some zero bytes, for the search of the first set bit
				out[i] = byte(rng.Uint32())
			}
		}
		return out
	}
	// The bit at position i of the whole string, from the most significant bit of byte 0.
	get := func(in []byte, i int) byte { return in[i/8] >> (7 - i%8) & 1 }
	moved := func(in []byte, s int, wrap bool) []byte {
		out, bits := make([]byte, len(in)), 8*len(in)
		for i := range bits {
			from := i + s
			if wrap {
				from = ((from % bits) + bits) % bits
			}
			if from >= 0 && from < bits {
				out[i/8] |= get(in, from) << (7 - i%8)
			}
		}
		return out
	}
	lengths := []int{127, 200, 513}
	for n := range 80 {
		lengths = append(lengths, n)
	}
	for _, n := range lengths {
		a, b := random(n), random(rng.IntN(n+9))
		shift := 0
		if n > 0 {
			shift = rng.IntN(18*n) - 9*n
		}
		equalBytes := func(call string, want []byte) {
			t.Helper()
			r.program = unit(t, fmt.Sprintf("[(builtin equalsByteString) %s (con bytestring #%x)]", call, want))
			if got := evaluate(r); got.status != statusOK {
				t.Fatalf("%d bytes, %s: want %x, status %d", n, call, want, got.status)
			}
		}
		equalInteger := func(call string, want int) {
			t.Helper()
			r.program = unit(t, fmt.Sprintf("[(builtin equalsInteger) %s (con integer %d)]", call, want))
			if got := evaluate(r); got.status != statusOK {
				t.Fatalf("%d bytes, %s: want %d, status %d", n, call, want, got.status)
			}
		}
		x, y := fmt.Sprintf("(con bytestring #%x)", a), fmt.Sprintf("(con bytestring #%x)", b)
		for name, op := range map[string]func(p, q byte) byte{
			"andByteString": func(p, q byte) byte { return p & q },
			"orByteString":  func(p, q byte) byte { return p | q },
			"xorByteString": func(p, q byte) byte { return p ^ q },
		} {
			for _, padding := range []string{"True", "False"} {
				short, long := a, b
				if len(b) < len(a) {
					short, long = b, a
				}
				want := make([]byte, len(short))
				for i := range short {
					want[i] = op(a[i], b[i])
				}
				if padding == "True" {
					want = append(want, long[len(short):]...)
				}
				equalBytes(fmt.Sprintf("[(builtin %s) (con bool %s) %s %s]", name, padding, x, y), want)
			}
		}
		complement, count, first := make([]byte, n), 0, -1
		for i, v := range a {
			complement[i] = ^v
		}
		for i := range 8 * n {
			count += int(get(a, i))
		}
		for k := range 8 * n {
			if a[n-1-k/8]>>(k%8)&1 == 1 {
				first = k
				break
			}
		}
		equalBytes("[(builtin complementByteString) "+x+"]", complement)
		equalInteger("[(builtin countSetBits) "+x+"]", count)
		equalInteger("[(builtin findFirstSetBit) "+x+"]", first)
		for _, s := range []int{shift, 1, -1, 7, -7, 8, -8, 8*n - 1, 1 - 8*n} {
			if n == 0 {
				continue
			}
			equalBytes(fmt.Sprintf("[(builtin shiftByteString) %s (con integer %d)]", x, s), moved(a, s, false))
			equalBytes(fmt.Sprintf("[(builtin rotateByteString) %s (con integer %d)]", x, s), moved(a, s, true))
		}
		if n > 0 {
			written := slices.Clone(a)
			var indices []string
			for range 5 {
				k := rng.IntN(8 * n)
				written[n-1-k/8] |= 1 << (k % 8)
				indices = append(indices, fmt.Sprint(k))
				r.program = unit(t, fmt.Sprintf("[(force (builtin ifThenElse)) [(builtin readBit) %s (con integer %d)] (con bool %s) (con bool %s)]",
					x, k, map[bool]string{true: "True", false: "False"}[a[n-1-k/8]>>(k%8)&1 == 1],
					map[bool]string{true: "False", false: "True"}[a[n-1-k/8]>>(k%8)&1 == 1]))
				if got := evaluate(r); got.status != statusOK {
					t.Fatalf("%d bytes: readBit %d, status %d", n, k, got.status)
				}
			}
			equalBytes(fmt.Sprintf("[(builtin writeBits) %s (con (list integer) [%s]) (con bool True)]", x,
				strings.Join(indices, ", ")), written)
		}
		equalBytes(fmt.Sprintf("[(builtin replicateByte) (con integer %d) (con integer 165)]", n), bytes.Repeat([]byte{165}, n))
	}
}

// Before protocol 9, PlutusV1 and V2 verify Ed25519 as cryptonite does: a key of small order
// and an S at or above the group order pass, which libsodium refuses from protocol 9.
func TestEd25519BeforeConwayIsLenient(t *testing.T) {
	// R = a*B and S = a mod L satisfy S*B = R + h*O for the identity key.
	seed := bytes.Repeat([]byte{7}, ed25519.SeedSize)
	public := ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
	expanded := sha512.Sum512(seed)
	expanded[0] &= 248
	expanded[31] = expanded[31]&127 | 64
	little := slices.Clone(expanded[:32])
	slices.Reverse(little)
	order, _ := new(big.Int).SetString("7237005577332262213973186563042994240857116359379907606001950938285454250989", 10)
	s := new(big.Int).Mod(new(big.Int).SetBytes(little), order)
	signature := func(s *big.Int) []byte {
		out := s.FillBytes(make([]byte, 32))
		slices.Reverse(out)
		return append(slices.Clone([]byte(public)), out...)
	}
	identity := append([]byte{1}, make([]byte, 31)...)
	r := edgeRequest(t)
	r.release, r.language = release136, 2
	v := loadVectors(t)
	r.costs = costArray(t, v.CostModels["2"])
	for _, sig := range [][]byte{signature(s), signature(new(big.Int).Add(s, order))} {
		program := flat(t, fmt.Sprintf("(program 1.0.0 (force [(force (builtin ifThenElse)) "+
			"[(builtin verifyEd25519Signature) (con bytestring #%x) (con bytestring #00) (con bytestring #%x)] "+
			"(delay (con unit ())) (delay (error))]))", identity, sig))
		for protocol, status := range map[uint32]int32{8: statusOK, 9: statusScriptFailure, 10: statusScriptFailure} {
			r.protocolMajor, r.program = protocol, program
			if got := evaluate(r); got.status != status {
				t.Errorf("protocol %d: status %d, want %d", protocol, got.status, status)
			}
		}
	}
}

// The reference reads every argument of a builtin before it charges the call, and checks the
// form of a list, array or pair inside the builtin, after the charge. A failed script then
// consumes only the startup cost in the first case.
func TestFailingChecksChargeAsTheReference(t *testing.T) {
	r := edgeRequest(t)
	startup := cek.ExBudget{Cpu: 100, Mem: 100}
	for charged, programs := range map[bool][]string{
		false: {
			"[(builtin consByteString) (con integer 300) (con bytestring #00)]",
			"[(builtin indexByteString) (con bytestring #00) (con integer 9223372036854775808)]",
			"[(builtin readBit) (con bytestring #00) (con integer 9223372036854775808)]",
			"[(builtin shiftByteString) (con bytestring #00) (con integer 9223372036854775808)]",
			"[(builtin rotateByteString) (con bytestring #00) (con integer 9223372036854775808)]",
			"[(force (builtin indexArray)) (con (array integer) [1]) (con integer 18446744073709551616)]",
			"[(builtin replicateByte) (con integer 1) (con integer 256)]",
			"[(builtin constrData) (con integer -1) (con (list data) [])]",
			"[(force (builtin headList)) (lam x x)]",
			"[(force (builtin mkCons)) (lam x x) (con (list integer) [1])]",
			"[(force (force (builtin fstPair))) (lam x x)]",
			"[(force (force (builtin sndPair))) (delay (con unit ()))]",
		},
		true: {
			"[(force (builtin headList)) (con integer 1)]",
			"[(force (builtin tailList)) (con integer 1)]",
			"[(force (builtin nullList)) (con integer 1)]",
			"[(force (force (builtin chooseList))) (con integer 1) (con integer 2) (con integer 3)]",
			"[(force (builtin mkCons)) (con integer 1) (con integer 2)]",
			"[(force (builtin mkCons)) (con data (I 1)) (con (list integer) [1])]",
			"[(force (builtin dropList)) (con integer 1) (con unit ())]",
			"[(force (builtin lengthOfArray)) (con (list integer) [1])]",
			"[(force (builtin listToArray)) (con integer 1)]",
			"[(force (builtin indexArray)) (con unit ()) (con integer 0)]",
		},
	} {
		for _, body := range programs {
			r.program = flat(t, "(program 1.1.0 "+body+")")
			got := evaluate(r)
			if got.status != statusScriptFailure || (got.used != startup) != charged {
				t.Errorf("%s: status %d, used %+v, want a failure, charged %v", body, got.status, got.used, charged)
			}
		}
		// A partial application checks no argument.
		r.program = flat(t, "(program 1.1.0 [(lam x (con unit ())) [(builtin addInteger) (con bool True)]])")
		if got := evaluate(r); got.status != statusOK {
			t.Errorf("partial application: status %d", got.status)
		}
	}
}

// run applies a script of PlutusV3 to the arguments and returns the status.
func run(t testing.TB, r request, program []byte, arguments ...data.PlutusData) int32 {
	t.Helper()
	r.program, r.arguments = program, array(t, arguments...)
	return evaluate(r).status
}

// decodeUtf8 accepts what utf8.Valid accepts: every short sequence of the bytes where a rule of
// UTF-8 starts or ends, and longer random strings, which also reach the eight-byte steps.
func TestDecodeUtf8MatchesUTF8(t *testing.T) {
	alphabet := []byte{0x00, 0x41, 0x7f, 0x80, 0x8f, 0x90, 0x9f, 0xa0, 0xbf, 0xc0, 0xc1, 0xc2, 0xdf,
		0xe0, 0xe1, 0xec, 0xed, 0xee, 0xef, 0xf0, 0xf1, 0xf3, 0xf4, 0xf5, 0xff}
	r := edgeRequest(t)
	program := flat(t, "(program 1.1.0 (lam x [(lam s (con unit ())) [(builtin decodeUtf8) [(builtin unBData) x]]]))")
	check := func(input []byte) {
		t.Helper()
		if got := run(t, r, program, data.NewByteString(input)) == statusOK; got != utf8.Valid(input) {
			t.Fatalf("%x: accepted %v, utf8.Valid %v", input, got, utf8.Valid(input))
		}
	}
	var all func(prefix []byte, left int)
	all = func(prefix []byte, left int) {
		check(prefix)
		if left > 0 {
			for _, c := range alphabet {
				all(append(prefix, c), left-1)
			}
		}
	}
	all(make([]byte, 0, 4), 4)
	rng := rand.New(rand.NewPCG(3, 4))
	for range 100_000 {
		var input []byte
		for range rng.IntN(12) {
			switch rng.IntN(4) {
			case 0:
				input = append(input, "ascii run"[:rng.IntN(9)]...)
			case 1:
				input = utf8.AppendRune(input, rune(rng.IntN(0x110000)))
			case 2:
				input = append(input, "\u20ac\U0001F600"...)
			default:
				input = append(input, alphabet[rng.IntN(len(alphabet))])
			}
		}
		check(input)
	}
}

// expModInteger with a modulus of one word does not use big.Int.Exp.
func TestExpModOneWordMatchesBigInt(t *testing.T) {
	rng := rand.New(rand.NewPCG(5, 6))
	word := func() *big.Int {
		switch rng.IntN(5) {
		case 0:
			return new(big.Int).SetUint64(1 + rng.Uint64N(20))
		case 1:
			return new(big.Int).SetUint64(math.MaxUint64 - rng.Uint64N(20))
		case 2:
			return new(big.Int).Lsh(big.NewInt(1), uint(rng.IntN(64)))
		case 3:
			return new(big.Int).SetUint64(1<<63 + rng.Uint64N(9) - 4)
		default:
			return new(big.Int).SetUint64(rng.Uint64() >> rng.IntN(64))
		}
	}
	number := func() *big.Int {
		n := new(big.Int)
		for range rng.IntN(4) {
			n.Lsh(n, 64).Add(n, word())
		}
		if rng.IntN(2) == 0 {
			n.Neg(n)
		}
		return n
	}
	r := edgeRequest(t)
	program := flat(t, "(program 1.1.0 (lam x (force [(force (builtin ifThenElse)) [(builtin equalsInteger) "+
		"[(builtin expModInteger) [(builtin unIData) [(force (builtin headList)) [(builtin unListData) x]]] "+
		"[(builtin unIData) [(force (builtin headList)) [(force (builtin tailList)) [(builtin unListData) x]]]] "+
		"[(builtin unIData) [(force (builtin headList)) [(force (builtin tailList)) [(force (builtin tailList)) [(builtin unListData) x]]]]]] "+
		"[(builtin unIData) [(force (builtin headList)) [(force (builtin tailList)) [(force (builtin tailList)) [(force (builtin tailList)) [(builtin unListData) x]]]]]]] "+
		"(delay (con unit ())) (delay (error))])))")
	for range 20_000 {
		base, exponent, modulus := number(), number(), word()
		if modulus.Sign() == 0 || modulus.Cmp(big.NewInt(1)) == 0 {
			continue
		}
		want := new(big.Int).Exp(base, new(big.Int).Abs(exponent), modulus)
		if exponent.Sign() < 0 {
			inverse := new(big.Int).ModInverse(new(big.Int).Mod(base, modulus), modulus)
			if inverse == nil {
				continue
			}
			want.Exp(inverse, new(big.Int).Abs(exponent), modulus)
		}
		args := data.NewList(data.NewInteger(base), data.NewInteger(exponent), data.NewInteger(modulus), data.NewInteger(want))
		if status := run(t, r, program, args); status != statusOK {
			t.Fatalf("%s^%s mod %s: status %d, want %s", base, exponent, modulus, status, want)
		}
	}
}

// From 16 points the G1 multi-scalar multiplication uses Pippenger's method. It gives the sum
// of the single multiplications, also for equal, negated and infinite points.
func TestMultiScalarMulMatchesSum(t *testing.T) {
	rng := rand.New(rand.NewPCG(7, 8))
	r := edgeRequest(t)
	_, _, g, _ := bls12381.Generators()
	compressed := func(k int64) string {
		var p bls12381.G1Affine
		p.ScalarMultiplication(&g, big.NewInt(k))
		b := p.Bytes()
		return fmt.Sprintf("[(builtin bls12_381_G1_uncompress) (con bytestring #%x)]", b[:])
	}
	for _, n := range []int{16, 17, 40, 130} {
		var scalars, points []string
		var sum []string
		for range n {
			s := big.NewInt(int64(rng.IntN(5)) - 2)
			if rng.IntN(2) == 0 {
				s.Lsh(big.NewInt(int64(rng.Uint32())+1), uint(rng.IntN(500)))
				if rng.IntN(2) == 0 {
					s.Neg(s)
				}
			}
			p := compressed(int64(rng.IntN(5)) - 2) // few points, so that buckets collide
			scalars, points = append(scalars, s.String()), append(points, p)
			sum = append(sum, fmt.Sprintf("[(builtin bls12_381_G1_scalarMul) (con integer %s) %s]", s, p))
		}
		total := sum[0]
		for _, term := range sum[1:] {
			total = "[(builtin bls12_381_G1_add) " + total + " " + term + "]"
		}
		list := "[(force (builtin mkCons)) " + points[n-1] + " (con (list bls12_381_G1_element) [])]"
		for i := n - 2; i >= 0; i-- {
			list = "[(force (builtin mkCons)) " + points[i] + " " + list + "]"
		}
		r.program = unit(t, fmt.Sprintf("[(builtin bls12_381_G1_equal) [(builtin bls12_381_G1_multiScalarMul) "+
			"(con (list integer) [%s]) %s] %s]", strings.Join(scalars, ", "), list, total))
		if got := evaluate(r); got.status != statusOK {
			t.Errorf("%d points: status %d", n, got.status)
		}
	}
}

// insertCoin keeps its result in a persistent tree. Chains of inserts and removals agree with a
// map, for every reader of a Value and for the values the chain started from.
func TestValueInsertMatchesMap(t *testing.T) {
	rng := rand.New(rand.NewPCG(9, 10))
	key := func() []byte {
		n := rng.IntN(40)
		if rng.IntN(3) == 0 {
			n = rng.IntN(4) // a few keys that the chain hits again
		}
		return []byte(fmt.Sprintf("%02d", n))[:1+rng.IntN(2)]
	}
	type pair struct{ policy, token string }
	check := func(v *syn.Value, model map[pair]int64) {
		t.Helper()
		policies, negative := map[string]int{}, false
		for k, q := range model {
			policies[k.policy]++
			negative = negative || q < 0
		}
		total, outer, inner, ok := v.Sizes()
		most := 0
		for _, n := range policies {
			most = max(most, n)
		}
		if !ok || total != len(model) || outer != len(policies) || inner != most || v.HasNegative() != negative {
			t.Fatalf("sizes %d %d %d %v, want %d %d %d", total, outer, inner, ok, len(model), len(policies), most)
		}
		for k, q := range model {
			got, found := v.LookupCoin([]byte(k.policy), []byte(k.token))
			if !found || got.Int64() != q {
				t.Fatalf("lookup %q %q: %v %v, want %d", k.policy, k.token, got, found, q)
			}
		}
	}
	entries := func(v *syn.Value) map[pair]int64 {
		out := map[pair]int64{}
		var last []byte
		for _, e := range v.Entries() {
			p := e.(*syn.ProtoPair)
			id := p.First.(*syn.ByteString).Inner
			if last != nil && bytes.Compare(last, id) >= 0 {
				t.Fatalf("policy %q after %q", id, last)
			}
			last = id
			var lastToken []byte
			for _, e := range p.Second.(*syn.ProtoList).List() {
				q := e.(*syn.ProtoPair)
				token := q.First.(*syn.ByteString).Inner
				if lastToken != nil && bytes.Compare(lastToken, token) >= 0 {
					t.Fatalf("token %q after %q", token, lastToken)
				}
				lastToken = token
				out[pair{string(id), string(token)}] = q.Second.(*syn.Integer).Inner.Int64()
			}
		}
		return out
	}
	for round := range 400 {
		v, err := syn.NewValue(nil)
		if err != nil {
			t.Fatal(err)
		}
		model := map[pair]int64{}
		type old struct {
			v     *syn.Value
			model map[pair]int64
		}
		var kept []old
		for step := range 1 + rng.IntN(300) {
			p, q := key(), key()
			amount := int64(rng.IntN(7) - 3)
			if round%3 == 0 && step > 100 {
				amount = 0 // shrink again
			}
			if v, err = v.Insert(p, q, big.NewInt(amount)); err != nil {
				t.Fatal(err)
			}
			if amount == 0 {
				delete(model, pair{string(p), string(q)})
			} else {
				model[pair{string(p), string(q)}] = amount
			}
			if rng.IntN(40) == 0 {
				kept = append(kept, old{v, maps.Clone(model)})
				if rng.IntN(2) == 0 {
					entries(v) // the next insert starts from both forms
				}
			}
		}
		check(v, model)
		// Contains reads the tree of v before the entries exist, then the entries.
		for _, o := range kept {
			check(o.v, o.model)
			want := true
			for k, n := range o.model {
				want = want && model[k] >= n && model[k] > 0 && n > 0
			}
			positive := !o.v.HasNegative() && !v.HasNegative()
			if positive && v.Contains(o.v) != want {
				t.Fatalf("round %d: contains %v", round, !want)
			}
		}
		if got := entries(v); !maps.Equal(got, model) {
			t.Fatalf("round %d: entries %v, want %v", round, got, model)
		}
		for _, o := range kept {
			if !v.HasNegative() && !o.v.HasNegative() {
				want := true
				for k, n := range o.model {
					want = want && model[k] >= n
				}
				if v.Contains(o.v) != want {
					t.Fatalf("round %d: contains on entries %v", round, !want)
				}
			}
			if !maps.Equal(entries(o.v), o.model) {
				t.Fatalf("round %d: an earlier value changed", round)
			}
		}
	}
}

// The AVX2 validator agrees with utf8.Valid: every short sequence of the boundary bytes at every
// position in and across its 32-byte blocks, and random mixtures with one changed byte.
func TestValidUTF8MatchesUTF8(t *testing.T) {
	alphabet := []byte{0x00, 0x41, 0x7f, 0x80, 0x8f, 0x90, 0x9f, 0xa0, 0xbf, 0xc0, 0xc1, 0xc2, 0xdf,
		0xe0, 0xe1, 0xec, 0xed, 0xee, 0xef, 0xf0, 0xf1, 0xf3, 0xf4, 0xf5, 0xff}
	check := func(input []byte) {
		if got := validUTF8(input); got != utf8.Valid(input) {
			t.Fatalf("%x: %v, utf8.Valid %v", input, got, !got)
		}
	}
	var sequences [][]byte
	var all func(prefix []byte, left int)
	all = func(prefix []byte, left int) {
		sequences = append(sequences, slices.Clone(prefix))
		if left > 0 {
			for _, c := range alphabet {
				all(append(prefix, c), left-1)
			}
		}
	}
	all(nil, 3)
	for _, filler := range []string{"a", "\u20ac", "\U0001F600"} {
		base := []byte(strings.Repeat(filler, 96/len(filler)))
		buffer := make([]byte, 0, 200)
		for at := 0; at <= 70; at++ {
			for _, sequence := range sequences {
				// The sequence replaces bytes of the filler; then the string also ends after it.
				buffer = append(append(append(buffer[:0], base[:at]...), sequence...), base[min(at+len(sequence), len(base)):]...)
				check(buffer)
				check(buffer[:at+len(sequence)])
			}
		}
	}
	rng := rand.New(rand.NewPCG(11, 12))
	for range 300_000 {
		var input []byte
		for len(input) < 30+rng.IntN(200) {
			switch rng.IntN(4) {
			case 0:
				input = append(input, "plain ascii text"[:rng.IntN(16)]...)
			case 1:
				input = utf8.AppendRune(input, rune(rng.IntN(0x110000)))
			case 2:
				input = append(input, "\u20ac\u00e9\U0001F600"...)
			default:
				input = utf8.AppendRune(input, rune(rng.IntN(0x800)))
			}
		}
		check(input)
		input[rng.IntN(len(input))] = alphabet[rng.IntN(len(alphabet))]
		check(input)
	}
}

// A block job reads its batch on its worker: a batch that does not read gives an engine fault for
// its scripts. The other queues refuse it at once.
func TestBadBatch(t *testing.T) {
	bad := []byte{0x87, 0x18}
	if id := startJob(bad, 16, pendingQueue, 0); id != 0 {
		t.Fatalf("pending queue: job %d", id)
	}
	id := startJob(bad, 16, blockQueue, 0)
	if id == 0 || pollJob(id, true) != jobDone {
		t.Fatalf("block queue: job %d", id)
	}
	defer endJob(id)
	if got, ok := jobResult(id, 0); !ok || got.status != statusEngineFault {
		t.Fatalf("block queue: result %+v %v", got, ok)
	}
}
