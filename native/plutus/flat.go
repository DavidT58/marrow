package main

import (
	"bytes"
	"cmp"
	"math"
	"math/big"
	"math/bits"
	"unicode/utf8"
	"unsafe"

	"github.com/blinklabs-io/plutigo/builtin"
	"github.com/blinklabs-io/plutigo/data"
	"github.com/blinklabs-io/plutigo/lang"
	"github.com/blinklabs-io/plutigo/syn"
)

// The FLAT program of a script, read as the reference reads it: plutus-core
// UntypedPlutusCore.Core.Instance.Flat, PlutusCore.Flat (1.71: FlatInstances and Value) and
// the flat package 0.6. The decoder keeps its own stacks and no limit that the ledger does not
// have, so no program can overflow the goroutine stack, and its work is linear in the program.

// Term tags.
const (
	tagVar = iota
	tagDelay
	tagLambda
	tagApply
	tagConstant
	tagForce
	tagError
	tagBuiltin
	tagConstr
	tagCase
)

// Constant type tags. typeApply applies the type after it to the next one.
const (
	typeInteger = iota
	typeByteString
	typeString
	typeUnit
	typeBool
	typeList
	typePair
	typeApply
	typeData
	typeG1
	typeG2
	typeMlResult
	typeArray
	typeValue
)

// decoder reads one program. With build it also makes the term that the CEK machine runs.
type decoder struct {
	rules
	data  []byte
	at    int // the next bit
	build bool
	// The bytes that the term holds so far; past limit, if not 0, the decoder gives up.
	held, limit int

	sums          bool   // the program version has constr and case
	scope, hidden int    // the lambdas and the constr or case terms around the current term
	open          bool   // a variable outside constr and case is free (Check.Scope)
	free          uint64 // the index of the first such variable

	frames  []frame
	tags    []byte // the type of the current constant
	types   []typeNode
	pending []int32
	values  []pendingValue
	chunks  []byte // the content of the last byte string
	groups  []byte // the 7-bit groups of the last integer

	// Pairs with an empty side take no input of their own: a few kilobytes can declare thousands
	// of such levels and thousands of values of the type, which would take gigabytes. So a chain
	// of them around a value of at most 64 bits is built once.
	memo    map[element]syn.IConstant
	marks   []mark   // the chains that value builds now
	probe   *decoder // reads ahead over the value inside a chain
	probing bool     // this is a probe: give up after 64 pending pairs

	delays    arena[syn.Delay[syn.DeBruijn]]
	forces    arena[syn.Force[syn.DeBruijn]]
	lambdas   arena[syn.Lambda[syn.DeBruijn]]
	applies   arena[syn.Apply[syn.DeBruijn]]
	variables arena[syn.Var[syn.DeBruijn]]
	constants arena[syn.Constant]
	integers  arena[integer]
	pairs     arena[syn.ProtoPair]
}

// integer is a decoded integer constant with its value, and room for a magnitude of one word
// and the carry of zigzag's increment.
type integer struct {
	syn.Integer
	value big.Int
	words [2]big.Word
}

// arena hands out nodes of one type from growing chunks.
type arena[T any] struct {
	free []T
	size int
}

// new hands out a node, and adds to held what a new chunk takes.
func (a *arena[T]) new(held *int) *T {
	if len(a.free) == 0 {
		a.size = min(max(2*a.size, 16), 1024)
		a.free = make([]T, a.size)
		*held += a.size * int(unsafe.Sizeof(a.free[0]))
	}
	node := &a.free[0]
	a.free = a.free[1:]
	return node
}

// The leaves that all programs share. Nothing writes to a decoded term.
var (
	sharedVariables [64]syn.Var[syn.DeBruijn]
	sharedBuiltins  [128]syn.Builtin
	sharedError     syn.Error
)

func init() {
	for i := range sharedVariables {
		sharedVariables[i].Name = syn.DeBruijn(i)
	}
	for i := range sharedBuiltins {
		sharedBuiltins[i].DefaultFunction = builtin.DefaultFunction(i)
	}
}

func (d *decoder) bit() (bool, bool) {
	i := d.at >> 3
	if i >= len(d.data) {
		return false, false
	}
	set := d.data[i]&(0x80>>(d.at&7)) != 0
	d.at++
	return set, true
}

// take reads n <= 8 bits.
func (d *decoder) take(n int) (byte, bool) {
	if d.at+n > 8*len(d.data) {
		return 0, false
	}
	i, offset := d.at>>3, d.at&7
	window := uint(d.data[i]) << 8
	if i+1 < len(d.data) {
		window |= uint(d.data[i+1])
	}
	d.at += n
	return byte(window >> (16 - offset - n) & (1<<n - 1)), true
}

// word reads a Word64: at most ten 7-bit groups, and the tenth holds 0 or 1.
func (d *decoder) word() (uint64, bool) {
	var value uint64
	for shift := 0; ; shift += 7 {
		group, ok := d.take(8)
		if !ok || shift == 63 && group > 1 {
			return 0, false
		}
		value |= uint64(group&0x7f) << shift
		if group < 0x80 {
			return value, true
		}
	}
}

// natural reads an unsigned number of any size into its 7-bit groups.
func (d *decoder) natural() ([]byte, bool) {
	d.groups = d.groups[:0]
	for {
		group, ok := d.take(8)
		if !ok {
			return nil, false
		}
		d.groups = append(d.groups, group&0x7f)
		if group < 0x80 {
			return d.groups, true
		}
	}
}

// filler reads the zero bits and the one bit that end a value on a byte boundary.
func (d *decoder) filler() bool {
	for {
		set, ok := d.bit()
		if !ok || set {
			return ok
		}
	}
}

// byteString reads a filler and the chunks of a byte string, which starts on a byte boundary.
// The result is valid until the next call.
func (d *decoder) byteString() ([]byte, bool) {
	if !d.filler() || d.at&7 != 0 {
		return nil, false
	}
	d.chunks = d.chunks[:0]
	for i := d.at >> 3; i < len(d.data); {
		n := int(d.data[i])
		i++
		if n == 0 {
			d.at = 8 * i
			return d.chunks, true
		}
		if n > len(d.data)-i {
			break
		}
		d.chunks = append(d.chunks, d.data[i:i+n]...)
		i += n
	}
	return nil, false
}

// script reads the program as deserialiseScript does: the language exists at this protocol
// version, and the whole input is one program. The term is nil without build.
func (d *decoder) script() (lang.LanguageVersion, syn.Term[syn.DeBruijn], bool) {
	var version lang.LanguageVersion
	if d.protocol < languageSince[d.language-1] {
		return version, nil, false
	}
	for i := range version {
		groups, ok := d.natural()
		if !ok {
			return version, nil, false
		}
		// Only its order against 1.1.0 and equality with the known versions count, so a
		// number above Word32 keeps one value that no version has.
		var number uint64
		for j, group := range groups {
			if group != 0 && (j > 4 || number+uint64(group)<<(7*j) > math.MaxUint32) {
				number = math.MaxUint32
				break
			}
			number |= uint64(group) << (7 * j)
		}
		version[i] = uint32(number)
	}
	d.sums = version[0] > 1 || version[0] == 1 && version[1] >= 1
	term, ok := d.term()
	if !ok || !d.filler() || d.at != 8*len(d.data) {
		return version, nil, false
	}
	return version, term, true
}

// frame is a term that waits for its parts.
type frame struct {
	tag    uint8
	second bool   // apply: the argument follows; case: the branches follow
	count  int    // the fields or branches so far
	index  uint64 // constr: the constructor
	term   syn.Term[syn.DeBruijn]
	list   []syn.Term[syn.DeBruijn]
}

func (d *decoder) term() (syn.Term[syn.DeBruijn], bool) {
	for {
		tag, ok := d.take(4)
		if !ok || d.full() {
			return nil, false
		}
		var t syn.Term[syn.DeBruijn]
		switch tag {
		case tagVar:
			index, ok := d.word()
			if !ok {
				return nil, false
			}
			if d.build {
				if !d.open && d.hidden == 0 && (index == 0 || index > uint64(d.scope)) {
					d.open, d.free = true, index
				}
				t = d.variable(index)
			}
		case tagDelay, tagForce, tagLambda:
			if d.build {
				d.frames = append(d.frames, frame{tag: tag})
				if tag == tagLambda {
					d.scope++
				}
			}
			continue
		case tagApply:
			d.frames = append(d.frames, frame{tag: tag})
			continue
		case tagConstant:
			value, ok := d.constant()
			if !ok {
				return nil, false
			}
			if d.build {
				node := d.constants.new(&d.held)
				node.Con = value
				t = node
			}
		case tagError:
			if d.build {
				t = &sharedError
			}
		case tagBuiltin:
			function, ok := d.take(7)
			if !ok || !d.allows(function) {
				return nil, false
			}
			if d.build {
				t = &sharedBuiltins[function]
			}
		case tagConstr:
			if !d.sums {
				return nil, false
			}
			index, ok := d.word()
			if !ok {
				return nil, false
			}
			fields, ok := d.bit()
			if !ok {
				return nil, false
			}
			if fields {
				d.frames = append(d.frames, frame{tag: tag, index: index})
				d.hidden++
				continue
			}
			if d.build {
				t = d.constr(index, []syn.Term[syn.DeBruijn]{})
			}
		case tagCase:
			if !d.sums {
				return nil, false
			}
			d.frames = append(d.frames, frame{tag: tag})
			d.hidden++
			continue
		default:
			return nil, false
		}
		// Give the finished term to the terms that wait for it.
	attach:
		for {
			if len(d.frames) == 0 {
				return t, true
			}
			f := &d.frames[len(d.frames)-1]
			switch f.tag {
			case tagDelay:
				node := d.delays.new(&d.held)
				node.Term = t
				t = node
			case tagForce:
				node := d.forces.new(&d.held)
				node.Term = t
				t = node
			case tagLambda:
				node := d.lambdas.new(&d.held)
				node.Body = t
				t = node
				d.scope--
			case tagApply:
				if !f.second {
					f.second, f.term = true, t
					break attach
				}
				if d.build {
					node := d.applies.new(&d.held)
					node.Function, node.Argument = f.term, t
					t = node
				}
			case tagConstr, tagCase:
				if f.tag == tagCase && !f.second {
					f.second, f.term = true, t
				} else {
					f.count++
					if d.build {
						f.list = append(f.list, t)
					}
				}
				more, ok := d.bit()
				if !ok {
					return nil, false
				}
				if more {
					break attach
				}
				d.hidden--
				if f.tag == tagConstr && d.bounded() && f.count > maxConstrFields {
					return nil, false
				}
				switch {
				case !d.build:
				case f.tag == tagConstr:
					t = d.constr(f.index, f.list)
				default:
					d.held += int(unsafe.Sizeof(syn.Case[syn.DeBruijn]{})) + cap(f.list)*int(unsafe.Sizeof(f.term))
					t = &syn.Case[syn.DeBruijn]{Constr: f.term, Branches: f.list}
				}
			}
			d.frames = d.frames[:len(d.frames)-1]
		}
	}
}

// full reports whether the term holds more than the limit.
func (d *decoder) full() bool { return d.limit != 0 && d.held > d.limit }

func (d *decoder) constr(index uint64, fields []syn.Term[syn.DeBruijn]) syn.Term[syn.DeBruijn] {
	var field syn.Term[syn.DeBruijn]
	d.held += int(unsafe.Sizeof(syn.Constr[syn.DeBruijn]{})) + cap(fields)*int(unsafe.Sizeof(field))
	return &syn.Constr[syn.DeBruijn]{Tag: index, Fields: fields}
}

func (d *decoder) variable(index uint64) syn.Term[syn.DeBruijn] {
	if index < uint64(len(sharedVariables)) {
		return &sharedVariables[index]
	}
	node := d.variables.new(&d.held)
	// An index above MaxInt is free in every scope, as MaxInt is.
	node.Name = syn.DeBruijn(min(index, math.MaxInt))
	return node
}

// typeNode is one type of a constant's type.
type typeNode struct {
	tag    uint8
	arity  uint8 // the type arguments still missing
	a, b   int32 // the arguments
	empty  bool  // a value takes no bits: it is built of unit and pair only
	only   int32 // a pair with one empty side: the type that reads all its bits, else 0
	typ    syn.Typ
	shared syn.IConstant // the value of an empty type
}

func (d *decoder) constant() (syn.IConstant, bool) {
	d.tags = d.tags[:0]
	for {
		more, ok := d.bit()
		if !ok {
			return nil, false
		}
		if !more {
			break
		}
		tag, ok := d.take(4)
		if !ok {
			return nil, false
		}
		d.tags = append(d.tags, tag)
	}
	if d.bounded() && len(d.tags) > maxTypeTags {
		return nil, false
	}
	// The tags are a tree in prefix notation: reading them backwards builds it from the leaves.
	d.types, d.pending = append(d.types[:0], typeNode{}), d.pending[:0]
	d.marks = d.marks[:0]
	clear(d.memo)
	for i := len(d.tags) - 1; i >= 0; i-- {
		node, ok := d.typeOf(d.tags[i])
		if !ok {
			return nil, false
		}
		d.pending = append(d.pending, int32(len(d.types)))
		d.types = append(d.types, node)
	}
	if len(d.pending) != 1 || d.types[d.pending[0]].arity != 0 {
		return nil, false
	}
	return d.value(d.pending[0])
}

// typeOf makes the node of one tag; typeApply takes its two arguments from the pending types.
func (d *decoder) typeOf(tag byte) (typeNode, bool) {
	node := typeNode{tag: tag}
	switch tag {
	case typeInteger, typeByteString, typeString, typeUnit, typeBool, typeData, typeG1, typeG2, typeMlResult:
	case typeValue:
		if d.release < release171 {
			return node, false
		}
	case typeList:
		node.arity = 1
	case typeArray:
		if d.release < release145 {
			return node, false
		}
		node.arity = 1
	case typePair:
		node.arity = 2
	case typeApply:
		if len(d.pending) < 2 {
			return node, false
		}
		function := d.types[d.pending[len(d.pending)-1]]
		argument := d.pending[len(d.pending)-2]
		d.pending = d.pending[:len(d.pending)-2]
		if function.arity == 0 || d.types[argument].arity != 0 {
			return node, false
		}
		node = typeNode{tag: function.tag, arity: function.arity - 1, a: argument}
		if function.tag == typePair && function.arity == 1 {
			node.a, node.b = function.a, argument
		}
	default:
		return node, false
	}
	if node.arity != 0 {
		return node, true
	}
	switch node.tag {
	case typeUnit:
		node.empty = true
	case typePair:
		a, b := d.types[node.a], d.types[node.b]
		node.empty = a.empty && b.empty
		switch {
		case node.empty:
		case a.empty:
			node.only = cmp.Or(b.only, node.b)
		case b.empty:
			node.only = cmp.Or(a.only, node.a)
		}
	}
	if !d.build {
		return node, true
	}
	node.typ = d.syntaxType(node)
	if node.tag == typeList || node.tag == typeArray || node.tag == typePair {
		d.held += 32
	}
	switch {
	case node.tag == typeUnit:
		node.shared = &syn.Unit{}
	case node.empty:
		node.shared = d.pair(&node, d.types[node.a].shared, d.types[node.b].shared)
	}
	return node, true
}

func (d *decoder) syntaxType(node typeNode) syn.Typ {
	switch node.tag {
	case typeInteger:
		return &syn.TInteger{}
	case typeByteString:
		return &syn.TByteString{}
	case typeString:
		return &syn.TString{}
	case typeUnit:
		return &syn.TUnit{}
	case typeBool:
		return &syn.TBool{}
	case typeData:
		return &syn.TData{}
	case typeG1:
		return &syn.TBls12_381G1Element{}
	case typeG2:
		return &syn.TBls12_381G2Element{}
	case typeMlResult:
		return &syn.TBls12_381MlResult{}
	case typeValue:
		return &syn.TValue{}
	case typeList:
		return &syn.TList{Typ: d.types[node.a].typ}
	case typeArray:
		return &syn.TArray{Typ: d.types[node.a].typ}
	default:
		return &syn.TPair{First: d.types[node.a].typ, Second: d.types[node.b].typ}
	}
}

// pendingValue is a pair, list or array that waits for its parts.
type pendingValue struct {
	node   int32
	second bool // pair: the first part is done
	left   int  // array of 1.45: the items left in the chunk
	first  syn.IConstant
	items  []syn.IConstant
}

// value reads a constant of the type d.types[root]. A list is a bit before each item; an array
// of 1.45 is chunks of a count byte and that many items (flat decodeArrayWith).
func (d *decoder) value(root int32) (syn.IConstant, bool) {
	d.values = d.values[:0]
	node := root
	for {
		if d.full() {
			return nil, false
		}
		t := &d.types[node]
		var value syn.IConstant
		switch {
		case t.empty:
			value = t.shared
		case t.tag == typePair:
			if !d.build && t.only != 0 {
				node = t.only
				continue
			}
			// Only the outermost pair of a chain can recall it.
			if d.build && t.only != 0 && (len(d.values) == 0 || d.types[d.values[len(d.values)-1].node].only != t.only) {
				if found, ok := d.recall(node, t.only); ok {
					value = found
					break
				}
			}
			if d.probing && len(d.values) == 64 {
				return nil, false // each pending pair takes a bit, so the value takes more than 64
			}
			d.values = append(d.values, pendingValue{node: node})
			node = t.a
			continue
		case t.tag == typeList || t.tag == typeArray && d.release >= release171:
			more, ok := d.bit()
			if !ok {
				return nil, false
			}
			if more {
				d.values = append(d.values, pendingValue{node: node})
				node = t.a
				continue
			}
			value = d.sequence(t, nil)
		case t.tag == typeArray:
			count, ok := d.take(8)
			if !ok {
				return nil, false
			}
			// Items that take no bits need no work without build: one input byte can
			// hold 255 of them, so only the chunk bytes count.
			for count != 0 && !d.build && d.types[t.a].empty {
				if count, ok = d.take(8); !ok {
					return nil, false
				}
			}
			if count != 0 {
				d.values = append(d.values, pendingValue{node: node, left: int(count)})
				node = t.a
				continue
			}
			value = d.sequence(t, nil)
		default:
			var ok bool
			if value, ok = d.atom(t.tag); !ok {
				return nil, false
			}
		}
		// Give the finished value to the containers that wait for it.
		for {
			if len(d.values) == 0 {
				return value, true
			}
			f := &d.values[len(d.values)-1]
			p := &d.types[f.node]
			switch {
			case p.tag == typePair:
				if f.second {
					value = d.pair(p, f.first, value)
					d.values = d.values[:len(d.values)-1]
					if n := len(d.marks); n > 0 && d.marks[n-1].depth == len(d.values) {
						d.memo[d.marks[n-1].key] = value
						d.marks = d.marks[:n-1]
					}
					continue
				}
				f.second, f.first = true, value
				node = p.b
			case p.tag == typeArray && d.release < release171:
				if d.build {
					f.items = append(f.items, value)
				}
				if f.left--; f.left == 0 {
					count, ok := d.take(8)
					if !ok {
						return nil, false
					}
					if count == 0 {
						value = d.sequence(p, f.items)
						d.values = d.values[:len(d.values)-1]
						continue
					}
					f.left = int(count)
				}
				node = p.a
			default:
				if d.build {
					f.items = append(f.items, value)
				}
				more, ok := d.bit()
				if !ok {
					return nil, false
				}
				if !more {
					value = d.sequence(p, f.items)
					d.values = d.values[:len(d.values)-1]
					continue
				}
				node = p.a
			}
			break
		}
	}
}

// element is a value of the type d.types[node] by the bits of the value inside its chain.
type element struct {
	node int32
	size uint8 // in bits
	bits uint64
}

// mark is a chain that value builds: the pending values below it and its key.
type mark struct {
	depth int
	key   element
}

// recall returns the value of the chain d.types[node] around d.types[inner] that the next
// bits encode, if they did so before. Otherwise it notes the chain that value builds now.
func (d *decoder) recall(node, inner int32) (syn.IConstant, bool) {
	if d.probe == nil {
		d.probe = &decoder{rules: d.rules, probing: true}
		d.memo = map[element]syn.IConstant{}
	}
	p := d.probe
	// The probe sees at least the 64 bits of a key and no more than 80.
	p.data, p.at, p.types = d.data[:min(len(d.data), d.at>>3+10)], d.at, d.types
	if _, ok := p.value(inner); !ok || p.at-d.at > 64 {
		return nil, false
	}
	key := element{node: node, size: uint8(p.at - d.at)}
	for i := d.at; i < p.at; i++ {
		key.bits = key.bits<<1 | uint64(d.data[i>>3]>>(7-i&7)&1)
	}
	if value, ok := d.memo[key]; ok {
		d.at = p.at
		return value, true
	}
	d.marks = append(d.marks, mark{depth: len(d.values), key: key})
	return nil, false
}

func (d *decoder) sequence(t *typeNode, items []syn.IConstant) syn.IConstant {
	var item syn.IConstant
	switch {
	case !d.build:
		return nil
	case t.tag == typeList:
		d.held += 64 + cap(items)*int(unsafe.Sizeof(item))
		return syn.WrapProtoList(d.types[t.a].typ, items)
	default:
		d.held += 64 + cap(items)*int(unsafe.Sizeof(item))
		return &syn.ProtoArray{ATyp: d.types[t.a].typ, Array: items}
	}
}

func (d *decoder) pair(t *typeNode, first, second syn.IConstant) syn.IConstant {
	if !d.build {
		return nil
	}
	pair := d.pairs.new(&d.held)
	*pair = syn.ProtoPair{FstType: d.types[t.a].typ, SndType: d.types[t.b].typ, First: first, Second: second}
	return pair
}

func (d *decoder) atom(tag uint8) (syn.IConstant, bool) {
	switch tag {
	case typeInteger:
		groups, ok := d.natural()
		if !ok || !d.build {
			return nil, ok
		}
		return d.integer(groups), true
	case typeByteString:
		content, ok := d.byteString()
		if !ok || !d.build {
			return nil, ok
		}
		d.held += 32 + len(content)
		return &syn.ByteString{Inner: append([]byte{}, content...)}, true
	case typeString:
		content, ok := d.byteString()
		if !ok || !utf8.Valid(content) {
			return nil, false
		}
		if !d.build {
			return nil, true
		}
		d.held += 16 + len(content)
		return &syn.String{Inner: string(content)}, true
	case typeBool:
		set, ok := d.bit()
		if !ok || !d.build {
			return nil, ok
		}
		d.held += 8
		return &syn.Bool{Inner: set}, true
	case typeData:
		content, ok := d.byteString()
		if !ok {
			return nil, false
		}
		// The reference ignores bytes after the first item (FlatViaSerialise).
		item, err := data.DecodePrefix(content)
		if err != nil || !d.build {
			return nil, err == nil
		}
		d.held += 16 + dataSize(item)
		return &syn.Data{Inner: item}, true
	case typeValue:
		return d.ledgerValue()
	default:
		// No BLS12-381 element or pairing result has a FLAT form.
		return nil, false
	}
}

// integer builds the constant of the zigzag groups of an integer.
func (d *decoder) integer(groups []byte) *syn.Integer {
	n := d.integers.new(&d.held)
	n.value.SetBits(n.words[:0])
	zigzag(&n.value, groups)
	n.SetInner(&n.value)
	if len(groups) > 18 { // the words beyond the two of the node
		d.held += len(groups)
	}
	return &n.Integer
}

// dataSize is about what the tree of a Data constant holds.
func dataSize(item data.PlutusData) int {
	size := 0
	for open := []data.PlutusData{item}; len(open) > 0; {
		item, open = open[len(open)-1], open[:len(open)-1]
		switch item := item.(type) {
		case *data.Constr:
			fields := item.Fields()
			size, open = size+96+16*len(fields), append(open, fields...)
		case *data.List:
			items := item.Items()
			size, open = size+64+16*len(items), append(open, items...)
		case *data.Map:
			pairs := item.Pairs()
			size += 64 + 32*len(pairs)
			for _, pair := range pairs {
				open = append(open, pair[0], pair[1])
			}
		case *data.Integer:
			size += 48 + item.Inner.BitLen()/8
		case *data.ByteString:
			size += 40 + len(item.Inner)
		}
	}
	return size
}

// zigzag sets z to the integer of the 7-bit groups, the least significant first.
func zigzag(z *big.Int, groups []byte) {
	if len(groups) <= 9 || len(groups) == 10 && groups[9] <= 1 {
		var small uint64
		for i, group := range groups {
			small |= uint64(group) << (7 * i)
		}
		z.SetInt64(int64(small>>1) ^ -int64(small&1))
		return
	}
	words := make([]big.Word, (7*len(groups)+bits.UintSize-1)/bits.UintSize)
	for i, group := range groups {
		word, shift := 7*i/bits.UintSize, 7*i%bits.UintSize
		words[word] |= big.Word(group) << shift
		if shift > bits.UintSize-7 && word+1 < len(words) {
			words[word+1] |= big.Word(group) >> (bits.UintSize - shift)
		}
	}
	z.SetBits(words)
	negative := z.Bit(0) == 1
	z.Rsh(z, 1)
	if negative {
		z.Not(z)
	}
}

// ledgerValue reads a Value constant of plutus 1.71 (PlutusCore.Value): currencies and their
// tokens in strictly ascending order, at most 32 bytes each, no empty currency and no
// quantity that is zero or outside a signed 128-bit integer.
func (d *decoder) ledgerValue() (syn.IConstant, bool) {
	var entries []syn.IConstant
	var currency []byte
	for first := true; ; first = false {
		more, ok := d.bit()
		if !ok {
			return nil, false
		}
		if !more {
			break
		}
		if currency, ok = d.key(currency, first); !ok {
			return nil, false
		}
		var tokens []syn.IConstant
		var token []byte
		for firstToken := true; ; firstToken = false {
			more, ok := d.bit()
			if !ok || firstToken && !more {
				return nil, false
			}
			if !more {
				break
			}
			if token, ok = d.key(token, firstToken); !ok {
				return nil, false
			}
			quantity, ok := d.natural()
			if !ok || !isQuantity(quantity) {
				return nil, false
			}
			if d.build {
				d.held += 192 + len(token)
				tokens = append(tokens, &syn.ProtoPair{
					FstType: &syn.TByteString{}, SndType: &syn.TInteger{},
					First: &syn.ByteString{Inner: bytes.Clone(token)}, Second: d.integer(quantity),
				})
			}
		}
		if d.build {
			d.held += 384 + len(currency)
			token := &syn.TPair{First: &syn.TByteString{}, Second: &syn.TInteger{}}
			entries = append(entries, &syn.ProtoPair{
				FstType: &syn.TByteString{}, SndType: &syn.TList{Typ: token},
				First:  &syn.ByteString{Inner: bytes.Clone(currency)},
				Second: syn.WrapProtoList(token, tokens),
			})
		}
	}
	if !d.build {
		return nil, true
	}
	value, err := syn.NewValue(entries)
	return value, err == nil
}

// key reads a currency or token name that must be greater than the previous one.
func (d *decoder) key(previous []byte, first bool) ([]byte, bool) {
	content, ok := d.byteString()
	if !ok || len(content) > data.MaxValueKeyLength || !first && bytes.Compare(previous, content) >= 0 {
		return nil, false
	}
	return append(previous[:0], content...), true
}

// isQuantity reports whether the zigzag groups are a non-zero signed 128-bit integer: a
// number below 2^128 other than zero.
func isQuantity(groups []byte) bool {
	nonZero := false
	for i, group := range groups {
		if group == 0 {
			continue
		}
		if i > 18 || i == 18 && group > 3 {
			return false
		}
		nonZero = true
	}
	return nonZero
}
