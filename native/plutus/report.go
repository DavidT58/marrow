package main

import (
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/blinklabs-io/plutigo/builtin"
	"github.com/blinklabs-io/plutigo/cek"
	"github.com/blinklabs-io/plutigo/data"
	"github.com/blinklabs-io/plutigo/syn"
)

// The bounds of one report, so that a script cannot make an answer of any size.
const (
	maxReportText  = 64 << 10 // bytes of the error, and again of the traces
	maxReportNodes = 1 << 16  // documents of the cause
)

// report is what the reference says of a script that failed: the `EvaluationError` of
// plutus-ledger-api as Ogmios writes it, `show (pretty err)` at 80 columns, and the messages
// that the script and its failed builtin logged.
type report struct {
	_      struct{} `cbor:",toarray"`
	Error  string
	Traces []string
}

const (
	evaluationFailure = "The machine terminated because of an error, either from a built-in " +
		"function or from an explicit use of 'error'."
	invalidResult = "The evaluation finished but the result value is not valid. Plutus V3 " +
		"scripts must return BuiltinUnit. Returning any other value is considered a failure."
	undecodable = "Failed to deserialise a script"
)

// failedStep is what the step that failed a run says, written while the machine holds its values.
type failedStep struct {
	message, cause string
	logs           []string
}

// explain is the report of a run that ended with a verdict other than success.
func explain(status int32, err error, step *failedStep, logs []string, left cek.ExBudget) report {
	var r report
	switch {
	case status == statusBudgetExhausted:
		r.Error = fmt.Sprintf("An error has occurred:\nThe machine terminated part way through evaluation due to "+
			"overspending the budget.\nThe budget when the machine terminated was:\n({cpu: %d\n"+
			"| mem: %d})\nNegative numbers indicate the overspent budget; note that this only "+
			"indicates the budget that was needed for the next step, not to run the program to "+
			"completion.", left.Cpu, left.Mem)
	case err == nil:
		r.Error = invalidResult
	default:
		failed := failedStep{message: evaluationFailure}
		var script *cek.ScriptError
		var typing *cek.TypeError
		switch {
		case step != nil:
			failed = *step
		case errors.As(err, &script) && script.Code == cek.ErrCodeExplicitError:
			failed.cause = "(error)"
		case errors.As(err, &typing) && typing.Code == cek.ErrCodeOpenTerm:
			failed.message = "Cannot evaluate an open term"
		}
		r.Error = "An error has occurred:\n" + failed.message
		if failed.cause != "" {
			r.Error += "\nCaused by: " + failed.cause
		}
		logs = append(logs[:len(logs):len(logs)], failed.logs...)
	}
	size := 0
	for _, line := range logs {
		if size += len(line); size > maxReportText {
			break
		}
		r.Traces = append(r.Traces, strings.Clone(line))
	}
	return r
}

// describe is what the reference says of a step that failed: the value that the machine applied
// to argument, or forced, or scrutinized with the branches of a case.
func describe(err error, value, argument cek.Value[syn.DeBruijn], forced bool, branches int,
	protocol uint32,
) *failedStep {
	if cek.IsBudgetError(err) {
		return nil
	}
	term, fault := cek.Discharge[syn.DeBruijn](value)
	if fault != nil {
		return nil
	}
	_, isBuiltin := application(term)
	switch {
	case argument != nil && isBuiltin:
		next, fault := cek.Discharge[syn.DeBruijn](argument)
		if fault != nil {
			return nil
		}
		term = &syn.Apply[syn.DeBruijn]{Function: term, Argument: next}
	case forced && isBuiltin:
		term = &syn.Force[syn.DeBruijn]{Term: term}
	}
	step := &failedStep{message: evaluationFailure}
	var code cek.ErrorCode
	var coded cek.EvalError
	if errors.As(err, &coded) {
		code = coded.ErrorCode()
	}
	switch {
	case code == cek.ErrCodeNonPolymorphic:
		step.message = "Attempted to instantiate a non-polymorphic term."
	case code == cek.ErrCodeNonFunctionalApp:
		step.message = "Attempted to apply a non-function."
	case code == cek.ErrCodeUnexpectedBuiltinArg:
		step.message = "A builtin received a term argument when something else was expected"
	case code == cek.ErrCodeBuiltinForceExpected:
		step.message = "A builtin expected a term argument, but something else was received"
	case argument == nil && !forced: // a case
		switch scrutinee := term.(type) {
		case *syn.Constr[syn.DeBruijn]:
			step.message = "Case expression missing the branch required by the scrutinee tag: " +
				strconv.FormatUint(uint64(scrutinee.Tag), 10)
		case *syn.Constant:
			step.message = "'case' over a value of a built-in type failed with\n" +
				caseFailure(scrutinee.Con, branches, protocol)
		default:
			step.message = "A non-constructor/non-builtin value was scrutinized in a case expression"
		}
	case isBuiltin:
		var typing *cek.TypeError
		if errors.As(err, &typing) {
			step.message = "Could not unlift a value"
		} else if whole, ok := application(term); ok {
			step.logs = builtinLogs(whole.function, whole.arguments)
		}
	}
	p := printer{left: maxReportNodes}
	step.cause = render(p.term(term), len("Caused by: "), maxReportText)
	return step
}

// caseFailure is the error of the caser of plutus-core for a constant.
func caseFailure(c syn.IConstant, branches int, protocol uint32) string {
	if protocol < 11 {
		return "'case' on values of built-in types is not supported in protocol version " +
			strconv.FormatUint(uint64(protocol), 10)
	}
	switch c := c.(type) {
	case *syn.Unit, *syn.Bool, *syn.Integer, *syn.ProtoPair:
	case *syn.ProtoList:
		if c.Len() == 0 && branches == 1 {
			return "Expected non-empty list, got empty list for casing list"
		}
	default:
		return typeName(c.Typ()) + " isn't supported in 'case'"
	}
	p := printer{left: maxReportNodes}
	return "'case " + render(p.constant(c, false), len("'case "), 1<<10) +
		"' is out of bounds for the given number of branches: " + strconv.Itoa(branches)
}

// builtinCall is a builtin with the arguments that it has.
type builtinCall struct {
	function  builtin.DefaultFunction
	arguments []syn.IConstant // nil for an argument that is not a constant
}

// application reads a term that applies a builtin.
func application(t syn.Term[syn.DeBruijn]) (builtinCall, bool) {
	var arguments []syn.IConstant
	for {
		switch term := t.(type) {
		case *syn.Apply[syn.DeBruijn]:
			var c syn.IConstant
			if constant, ok := term.Argument.(*syn.Constant); ok {
				c = constant.Con
			}
			arguments = append(arguments, c)
			t = term.Function
		case *syn.Force[syn.DeBruijn]:
			t = term.Term
		case *syn.Builtin:
			for i, j := 0, len(arguments)-1; i < j; i, j = i+1, j-1 {
				arguments[i], arguments[j] = arguments[j], arguments[i]
			}
			return builtinCall{term.DefaultFunction, arguments}, true
		default:
			return builtinCall{}, false
		}
	}
}

// builtinLogs is what a failed builtin logs, plutus-core: PlutusCore.Default.Builtins,
// PlutusCore.Bitwise and PlutusCore.Crypto. Others log nothing.
func builtinLogs(fn builtin.DefaultFunction, arguments []syn.IConstant) []string {
	at := func(i int) syn.IConstant {
		if i < len(arguments) {
			return arguments[i]
		}
		return nil
	}
	integer := func(i int) (int64, string, bool) {
		n, ok := at(i).(*syn.Integer)
		if !ok {
			return 0, "", false
		}
		if n.Inner.IsInt64() {
			return n.Inner.Int64(), n.Inner.String(), true
		}
		if n.Inner.Sign() < 0 {
			return math.MinInt64, n.Inner.String(), true
		}
		return math.MaxInt64, n.Inner.String(), true
	}
	bytes := func(i int) ([]byte, bool) {
		b, ok := at(i).(*syn.ByteString)
		if !ok {
			return nil, false
		}
		return b.Inner, true
	}
	line := func(s ...string) []string { return s }
	switch fn {
	case builtin.DivideInteger, builtin.QuotientInteger, builtin.RemainderInteger, builtin.ModInteger:
		if n, _, ok := integer(1); ok && n == 0 {
			return line("Cannot divide by zero")
		}
	case builtin.IndexByteString:
		return line("Index out of bounds")
	case builtin.DecodeUtf8:
		return line("decodeUtf8: invalid input")
	case builtin.HeadList, builtin.TailList:
		return line("Expected a non-empty list but got an empty one")
	case builtin.UnConstrData, builtin.UnMapData, builtin.UnListData, builtin.UnIData, builtin.UnBData:
		want := map[builtin.DefaultFunction]string{builtin.UnConstrData: "Constr", builtin.UnMapData: "Map",
			builtin.UnListData: "List", builtin.UnIData: "I", builtin.UnBData: "B"}[fn]
		return line("Expected the " + want + " constructor but got a different one")
	case builtin.IndexArray:
		return line("Array index out of bounds")
	case builtin.IntegerToByteString:
		width, shown, ok := integer(1)
		value, isInteger := at(2).(*syn.Integer)
		if !ok || !isInteger {
			return nil
		}
		switch {
		case width < 0:
			return line("integerToByteString: negative length argument", "Length requested: "+shown)
		case width > 8192:
			return line("integerToByteString: requested length is too long (maximum is 8192 bytes)",
				"Length requested: "+shown)
		case width == 0 && value.Inner.BitLen() > 8*8192:
			return line("integerToByteString: input too long (maximum is 2^65536-1)",
				"Length required: "+strconv.Itoa((value.Inner.BitLen()-1)/8+1))
		case value.Inner.Sign() < 0:
			return line("integerToByteString: cannot convert negative Integer", "Input: "+value.Inner.String())
		}
		return line("integerToByteString: cannot represent Integer in given number of bytes",
			"Input: "+value.Inner.String(), "Bytes requested: "+shown)
	case builtin.ReadBit:
		if _, index, ok := integer(1); ok {
			return line("readBit: index out of bounds", "Index: "+index)
		}
	case builtin.WriteBits:
		content, ok := bytes(0)
		indexes, isList := at(1).(*syn.ProtoList)
		if !ok || !isList {
			return nil
		}
		for _, item := range indexes.List() {
			if n, ok := item.(*syn.Integer); ok &&
				(n.Inner.Sign() < 0 || !n.Inner.IsInt64() || n.Inner.Int64() >= 8*int64(len(content))) {
				return line("writeBits: index out of bounds", "Index: "+n.Inner.String())
			}
		}
	case builtin.ReplicateByte:
		switch n, shown, ok := integer(0); {
		case ok && n < 0:
			return line("replicateByte: negative length requested")
		case ok && n > 8192:
			return line("replicateByte: requested length is too long (maximum is 8192 bytes)",
				"Length requested: "+shown)
		}
	case builtin.ExpModInteger:
		_, base, ok := integer(0)
		exponent, isExponent := at(1).(*syn.Integer)
		modulus, isModulus := at(2).(*syn.Integer)
		if !ok || !isExponent || !isModulus {
			return nil
		}
		switch {
		case modulus.Inner.Sign() < 0:
			return line("expModInteger: negative modulus")
		case modulus.Inner.Sign() == 0:
			return line("expMod: invalid modulus")
		case exponent.Inner.Sign() < 0:
			return line("expMod: " + base + " is not invertible modulo " + modulus.Inner.String())
		}
		return line("expMod: out of bounds")
	case builtin.VerifyEd25519Signature:
		key, _ := bytes(0)
		signature, _ := bytes(2)
		what := "Invalid verification key."
		if len(key) == 32 && len(signature) != 64 {
			what = "Invalid signature."
		}
		return line("Ed25519 signature verification: " + what)
	case builtin.VerifyEcdsaSecp256k1Signature:
		key, _ := bytes(0)
		message, _ := bytes(1)
		signature, _ := bytes(2)
		what := "Invalid verification key."
		if len(key) == 33 && len(signature) != 64 {
			what = "Invalid signature."
		} else if len(key) == 33 && len(message) != 32 {
			what = "Invalid message hash."
		}
		return line("ECDSA SECP256k1 signature verification: " + what)
	case builtin.VerifySchnorrSecp256k1Signature:
		key, _ := bytes(0)
		signature, _ := bytes(2)
		what := "Invalid verification key."
		if len(key) == 32 && len(signature) != 64 {
			what = "Invalid signature."
		}
		return line("Schnorr SECP256k1 signature verification: " + what)
	}
	return nil
}

// The documents of the `prettyprinter` library that the classic `Pretty` instances of plutus-core
// build for a term, laid out as `layoutPretty defaultLayoutOptions` does.
type doc struct {
	kind         docKind
	indent       int    // nest
	text, broken string // text; bracket: its form on one line, and the one of a broken group
	kids         []*doc // cat; nest, align and group have one
	// The width on one line, of the first line when no break ends it, and before the first break,
	// the least over the choices of the groups inside.
	flat, open, closed int
}

type docKind uint8

const (
	docText docKind = iota
	docLine         // a space in a group on one line
	docSoftLine     // nothing in a group on one line
	docBracket
	docCat
	docNest
	docAlign
	docGroup
)

const (
	columns = 80
	// The width of a line that no choice can end or continue.
	never = math.MaxInt / 4
)

// printer makes the documents of one cause, at most left of them.
type printer struct{ left int }

func (p *printer) node(d doc) *doc {
	p.left--
	return &d
}

func (p *printer) text(s string) *doc {
	width := utf8.RuneCountInString(s)
	return p.node(doc{kind: docText, text: s, flat: width, open: width, closed: never})
}

func (p *printer) line() *doc {
	return p.node(doc{kind: docLine, flat: 1, open: never})
}

func (p *printer) softLine() *doc {
	return p.node(doc{kind: docSoftLine, open: never})
}

func (p *printer) bracket(flat, broken string) *doc {
	return p.node(doc{kind: docBracket, text: flat, broken: broken, flat: len(flat), open: len(broken), closed: never})
}

func (p *printer) cat(parts ...*doc) *doc {
	d := doc{kind: docCat, kids: parts, closed: never}
	for _, part := range parts {
		d.flat = min(d.flat+part.flat, never)
		d.closed = min(d.closed, d.open+part.closed)
		d.open = min(d.open+part.open, never)
	}
	return p.node(d)
}

func (p *printer) nest(indent int, of *doc) *doc {
	return p.node(doc{kind: docNest, indent: indent, kids: []*doc{of}, flat: of.flat, open: of.open, closed: of.closed})
}

func (p *printer) align(of *doc) *doc {
	return p.node(doc{kind: docAlign, kids: []*doc{of}, flat: of.flat, open: of.open, closed: of.closed})
}

func (p *printer) group(of *doc) *doc {
	return p.node(doc{kind: docGroup, kids: []*doc{of}, flat: of.flat, open: min(of.flat, of.open), closed: of.closed})
}

// sep is the `sep` of the parts: on one line, or each on its own.
func (p *printer) sep(parts []*doc) *doc {
	var joined []*doc
	for i, part := range parts {
		if i > 0 {
			joined = append(joined, p.line())
		}
		joined = append(joined, part)
	}
	return p.group(p.cat(joined...))
}

// section is the `section'` of Prettyprinter.Custom: the content is indented, the delimiters not.
func (p *printer) section(open, content, close *doc) *doc {
	return p.group(p.cat(p.nest(2, p.cat(open, content)), close))
}

func (p *printer) sexp(keyword string, parts ...*doc) *doc {
	after := p.line()
	if len(parts) == 0 {
		after = p.softLine()
	}
	return p.section(p.cat(p.text("("+keyword), after), p.sep(parts), p.cat(p.softLine(), p.text(")")))
}

// list is `list`, or with parentheses `tupled`.
func (p *printer) list(open, close string, items []*doc) *doc {
	first := p.bracket(open, open+" ")
	last := p.bracket(close, " "+close)
	if len(items) < 2 {
		return p.group(p.cat(append(append([]*doc{first}, items...), last)...))
	}
	rows := make([]*doc, 0, 2*len(items))
	for i, item := range items {
		head := first
		if i > 0 {
			rows = append(rows, p.softLine())
			head = p.text(", ")
		}
		rows = append(rows, p.cat(head, item))
	}
	return p.group(p.cat(p.group(p.cat(rows...)), last))
}

// term is the classic `pretty` of a term with de Bruijn indices.
func (p *printer) term(t syn.Term[syn.DeBruijn]) *doc {
	if p.left <= 0 {
		return p.text("…")
	}
	switch t := t.(type) {
	case *syn.Var[syn.DeBruijn]:
		return p.text("i!" + strconv.Itoa(int(t.Name)))
	case *syn.Delay[syn.DeBruijn]:
		return p.sexp("delay", p.term(t.Term))
	case *syn.Force[syn.DeBruijn]:
		return p.sexp("force", p.term(t.Term))
	case *syn.Lambda[syn.DeBruijn]:
		return p.sexp("lam", p.text("i!"+strconv.Itoa(int(t.ParameterName))), p.term(t.Body))
	case *syn.Apply[syn.DeBruijn]:
		content := p.sep([]*doc{p.term(t.Function), p.term(t.Argument)})
		return p.section(p.cat(p.text("["), p.line()), content, p.cat(p.line(), p.text("]")))
	case *syn.Constant:
		return p.sexp("con", p.text(typeName(t.Con.Typ())), p.constant(t.Con, true))
	case *syn.Builtin:
		return p.sexp("builtin", p.text(t.DefaultFunction.String()))
	case *syn.Constr[syn.DeBruijn]:
		parts := []*doc{p.text(strconv.FormatUint(uint64(t.Tag), 10))}
		for _, field := range t.Fields {
			if p.left <= 0 {
				break
			}
			parts = append(parts, p.term(field))
		}
		return p.sexp("constr", parts...)
	case *syn.Case[syn.DeBruijn]:
		parts := []*doc{p.term(t.Constr)}
		for _, branch := range t.Branches {
			if p.left <= 0 {
				break
			}
			parts = append(parts, p.term(branch))
		}
		return p.sexp("case", parts...)
	default:
		return p.sexp("error")
	}
}

// typeName is the `pretty` of the type of a constant, in parentheses when it applies one.
func typeName(t syn.Typ) string {
	switch t := t.(type) {
	case *syn.TInteger:
		return "integer"
	case *syn.TByteString:
		return "bytestring"
	case *syn.TString:
		return "string"
	case *syn.TUnit:
		return "unit"
	case *syn.TBool:
		return "bool"
	case *syn.TData:
		return "data"
	case *syn.TList:
		return "(list " + typeName(t.Typ) + ")"
	case *syn.TArray:
		return "(array " + typeName(t.Typ) + ")"
	case *syn.TPair:
		return "(pair " + typeName(t.First) + " " + typeName(t.Second) + ")"
	case *syn.TBls12_381G1Element:
		return "bls12_381_G1_element"
	case *syn.TBls12_381G2Element:
		return "bls12_381_G2_element"
	case *syn.TBls12_381MlResult:
		return "bls12_381_mlresult"
	default:
		return "value"
	}
}

// constant is the `pretty` of a constant. A Data application takes parentheses as the argument of
// `con`.
func (p *printer) constant(c syn.IConstant, argument bool) *doc {
	if p.left <= 0 {
		return p.text("…")
	}
	switch c := c.(type) {
	case *syn.Integer:
		if c.Inner.BitLen() > 8*maxReportText {
			return p.text("…")
		}
		return p.text(c.Inner.String())
	case *syn.ByteString:
		return p.text(hexed(c.Inner))
	case *syn.String:
		return p.text(quoted(c.Inner))
	case *syn.Unit:
		return p.text("()")
	case *syn.Bool:
		if c.Inner {
			return p.text("True")
		}
		return p.text("False")
	case *syn.ProtoList:
		return p.list("[", "]", p.constants(c.List()))
	case *syn.ProtoArray:
		return p.list("[", "]", p.constants(c.Array))
	case *syn.ProtoPair:
		return p.list("(", ")", p.constants([]syn.IConstant{c.First, c.Second}))
	case *syn.Value:
		return p.list("[", "]", p.constants(c.Entries()))
	case *syn.Data:
		return p.data(c.Inner, argument)
	default:
		return p.text("<" + typeName(c.Typ()) + ">")
	}
}

func (p *printer) constants(items []syn.IConstant) []*doc {
	var docs []*doc
	for _, item := range items {
		if p.left <= 0 {
			return append(docs, p.text("…"))
		}
		docs = append(docs, p.constant(item, false))
	}
	return docs
}

// data is the `pretty` of PlutusCore.Data: a constructor applied to its parts.
func (p *printer) data(d data.PlutusData, argument bool) *doc {
	if p.left <= 0 {
		return p.text("…")
	}
	var head string
	var items []data.PlutusData
	var pairs [][2]data.PlutusData
	switch d := d.(type) {
	case *data.Constr:
		head, items = "Constr "+d.Tag.String(), d.Fields()
	case *data.List:
		head, items = "List", d.Items()
	case *data.Map:
		head, pairs = "Map", d.Pairs()
	case *data.Integer:
		head = "I " + d.Inner.String()
	case *data.ByteString:
		head = "B " + hexed(d.Inner)
	}
	var application *doc
	switch d.(type) {
	case *data.Constr, *data.List, *data.Map:
		var parts []*doc
		for _, item := range items {
			if p.left <= 0 {
				parts = append(parts, p.text("…"))
				break
			}
			parts = append(parts, p.data(item, false))
		}
		for _, pair := range pairs {
			if p.left <= 0 {
				parts = append(parts, p.text("…"))
				break
			}
			parts = append(parts, p.list("(", ")", []*doc{p.data(pair[0], false), p.data(pair[1], false)}))
		}
		application = p.align(p.nest(2, p.sep([]*doc{p.text(head), p.list("[", "]", parts)})))
	default:
		application = p.text(head)
	}
	if argument {
		return p.cat(p.text("("), application, p.text(")"))
	}
	return application
}

// hexed is a byte string as plutus writes it, cut after the bytes that a report can hold.
func hexed(b []byte) string {
	if len(b) > maxReportText/2 {
		return "#" + hex.EncodeToString(b[:maxReportText/2]) + "…"
	}
	return "#" + hex.EncodeToString(b)
}

// quoted is a string constant as plutus writes it: printable characters as they are, and the
// others as `showLitChar` of Haskell writes them.
func quoted(s string) string {
	controls := [...]string{"NUL", "SOH", "STX", "ETX", "EOT", "ENQ", "ACK", "a", "b", "t", "n", "v",
		"f", "r", "SO", "SI", "DLE", "DC1", "DC2", "DC3", "DC4", "NAK", "SYN", "ETB", "CAN", "EM",
		"SUB", "ESC", "FS", "GS", "RS", "US"}
	var b strings.Builder
	b.WriteByte('"')
	for _, c := range s {
		switch {
		case b.Len() > maxReportText:
			b.WriteString("…\"")
			return b.String()
		case c == '"' || c == '\\':
			b.WriteByte('\\')
			b.WriteRune(c)
		case unicode.IsPrint(c):
			b.WriteRune(c)
		case c < ' ':
			b.WriteString("\\" + controls[c])
		case c == 0x7f:
			b.WriteString("\\DEL")
		default:
			b.WriteString("\\" + strconv.Itoa(int(c)))
		}
	}
	b.WriteByte('"')
	return b.String()
}

type layoutFrame struct {
	indent int
	flat   bool
	doc    *doc
}

// render lays d out from column, as `layoutPretty defaultLayoutOptions` does: a group is on one
// line when the rest of its line then fits in 80 columns, and an empty line has no indentation.
// The text is cut after limit bytes.
func render(d *doc, column, limit int) string {
	var out strings.Builder
	stack := []layoutFrame{{doc: d}}
	pending := 0
	write := func(s string) {
		for ; pending > 0; pending-- {
			out.WriteByte(' ')
		}
		out.WriteString(s)
	}
	for len(stack) > 0 && out.Len() <= limit {
		f := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		switch f.doc.kind {
		case docText:
			if f.doc.text != "" {
				write(f.doc.text)
				column += f.doc.flat
			}
		case docLine, docSoftLine:
			if !f.flat {
				out.WriteByte('\n')
				pending, column = f.indent, f.indent
			} else if f.doc.kind == docLine {
				write(" ")
				column++
			}
		case docBracket:
			s := f.doc.text
			if !f.flat {
				s = f.doc.broken
			}
			write(s)
			column += len(s)
		case docCat:
			for i := len(f.doc.kids) - 1; i >= 0; i-- {
				stack = append(stack, layoutFrame{f.indent, f.flat, f.doc.kids[i]})
			}
		case docNest:
			stack = append(stack, layoutFrame{f.indent + f.doc.indent, f.flat, f.doc.kids[0]})
		case docAlign:
			stack = append(stack, layoutFrame{column, f.flat, f.doc.kids[0]})
		case docGroup:
			flat := f.flat || fits(stack, f.doc.kids[0].flat, column)
			stack = append(stack, layoutFrame{f.indent, flat, f.doc.kids[0]})
		}
	}
	text := out.String()
	if len(text) <= limit {
		return text
	}
	cut := limit
	for cut > 0 && !utf8.RuneStart(text[cut]) {
		cut--
	}
	return text[:cut] + "…"
}

// fits says whether a group of width flat at column leaves the rest of its line, in stack, room.
func fits(stack []layoutFrame, flat, column int) bool {
	if column > columns || flat > columns-column {
		return false
	}
	room, used := columns-column, flat
	for i := len(stack) - 1; i >= 0; i-- {
		d := stack[i].doc
		if stack[i].flat {
			used = min(used+d.flat, never)
		} else {
			if used+d.closed <= room {
				return true
			}
			used = min(used+d.open, never)
		}
		if used > room {
			return false
		}
	}
	return true
}
