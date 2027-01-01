package main

import (
	"fmt"
	"sync"
	"testing"

	"github.com/blinklabs-io/plutigo/data"
)

// Runs of one program at the same time, some with the kept decoded form, give the verdict and
// units of its first run. `go test -race` also checks that no run writes into the program.
func TestProgramsRunConcurrently(t *testing.T) {
	var requests []request
	v := loadVectors(t)
	for i, c := range v.Cases {
		if i%7 == 0 {
			requests = append(requests, v.request(t, c))
		}
	}
	value := "(con value [(#aa, [(#bb, 1), (#cc, 2)]), (#dd, [(#ee, 3)])])"
	insert := "[(builtin insertCoin) (con bytestring #aa) (con bytestring #ff) (con integer 5) v]"
	list := "(con (list integer) [1, 2, 3])"
	datum := `(con data (Constr 0 [Map [(B #aa, I 1)], List [I 2, B #0102]]))`
	for _, body := range []string{
		// Every builtin that reads a Value, on the constant and on the tree an insert made.
		fmt.Sprintf("[(lam v [(lam w [(lam a [(lam b [(lam c [(lam d [(lam e (con unit ())) "+
			"[(builtin valueData) w]]) [(builtin scaleValue) (con integer 3) w]]) [(builtin unionValue) w v]]) "+
			"[(builtin valueContains) v w]]) [(builtin lookupCoin) (con bytestring #aa) (con bytestring #ff) w]]) "+
			"%s]) %s]", insert, value),
		fmt.Sprintf("[(lam v [(lam a (con unit ())) [(builtin valueData) %s]]) %s]", insert, value),
		fmt.Sprintf("[(lam l [(lam a [(lam b (con unit ())) [(force (builtin headList)) [(force (builtin tailList)) l]]]) "+
			"[(force (builtin mkCons)) (con integer 0) l]]) %s]", list),
		fmt.Sprintf("[(lam d [(lam a (con unit ())) [(builtin unConstrData) d]]) %s]", datum),
		"[(lam b [(lam a (con unit ())) [(builtin appendByteString) [(builtin sliceByteString) (con integer 0) " +
			"(con integer 2) b] b]]) (con bytestring #010203040506070809)]",
		"[(lam n [(lam a (con unit ())) [(builtin multiplyInteger) n n]]) (con integer 123456789012345678901234567890)]",
		"[(lam x (con unit ())) [(force (builtin indexArray)) [(force (builtin listToArray)) " + list + "] (con integer 1)]]",
		// A program that does not decode gives the same failure when it is kept.
		"(con unit ())",
	} {
		r := edgeRequest(t)
		r.program = flat(t, "(program 1.1.0 (lam ctx "+body+"))")
		if body == "(con unit ())" {
			r.program = r.program[:len(r.program)-2]
		}
		r.arguments = array(t, data.NewConstr(0))
		requests = append(requests, r)
	}
	var first []verdict
	for _, r := range requests {
		first = append(first, evaluate(r))
	}
	var group sync.WaitGroup
	for range 8 {
		group.Add(1)
		go func() {
			defer group.Done()
			for range 20 {
				for i, r := range requests {
					if got := evaluate(r); got != first[i] {
						t.Errorf("program %d: %+v, first run %+v", i, got, first[i])
						return
					}
				}
			}
		}()
	}
	group.Wait()
	programs.Lock()
	defer programs.Unlock()
	if programs.order.Len() == 0 {
		t.Fatal("no program was kept")
	}
}
