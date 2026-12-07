package taint

// Lattice describes a forward data-flow problem over block states.
type Lattice[S any] interface {
	Bottom() S
	Join(a, b S) S
	Equal(a, b S) bool
	// Transfer applies a block's statements to the state at its start.
	Transfer(b *Block, in S) S
}

// MaxVisits bounds the solver per block so pathological graphs terminate
// even if a lattice is not monotone.
const MaxVisits = 50

// Solve runs a worklist algorithm until no block's state changes and returns
// the state at the start of each block. entry is the state at fn.Entry.
func Solve[S any](fn *Func, l Lattice[S], entry S) map[*Block]S {
	in := make(map[*Block]S, len(fn.Blocks))
	out := make(map[*Block]S, len(fn.Blocks))
	for _, b := range fn.Blocks {
		in[b], out[b] = l.Bottom(), l.Bottom()
	}
	in[fn.Entry] = entry
	visits := map[*Block]int{}
	work := []*Block{fn.Entry}
	queued := map[*Block]bool{fn.Entry: true}
	for len(work) > 0 {
		b := work[0]
		work = work[1:]
		queued[b] = false
		visits[b]++
		if b != fn.Entry {
			s := l.Bottom()
			for _, p := range b.Preds {
				s = l.Join(s, out[p])
			}
			in[b] = s
		}
		o := l.Transfer(b, in[b])
		if visits[b] > 1 && l.Equal(o, out[b]) {
			continue
		}
		out[b] = o
		if visits[b] >= MaxVisits {
			continue
		}
		for _, s := range b.Succs {
			if !queued[s] {
				queued[s] = true
				work = append(work, s)
			}
		}
	}
	return in
}

// ---- Reaching definitions ----

// DefSet maps a variable to the statements whose assignment may reach a point.
type DefSet map[string]map[*Stmt]bool

type reaching struct{}

func (reaching) Bottom() DefSet { return DefSet{} }

func (reaching) Join(a, b DefSet) DefSet {
	out := DefSet{}
	for _, s := range []DefSet{a, b} {
		for v, defs := range s {
			if out[v] == nil {
				out[v] = map[*Stmt]bool{}
			}
			for d := range defs {
				out[v][d] = true
			}
		}
	}
	return out
}

func (reaching) Equal(a, b DefSet) bool {
	if len(a) != len(b) {
		return false
	}
	for v, da := range a {
		db := b[v]
		if len(da) != len(db) {
			return false
		}
		for d := range da {
			if !db[d] {
				return false
			}
		}
	}
	return true
}

func (r reaching) Transfer(b *Block, in DefSet) DefSet {
	out := r.Join(in, DefSet{})
	for _, s := range b.Stmts {
		if s.Kind != Assign {
			continue
		}
		for _, t := range s.Targets {
			if s.Weak && out[t] != nil {
				out[t][s] = true
				continue
			}
			out[t] = map[*Stmt]bool{s: true} // a strong update kills earlier defs
		}
	}
	return out
}

// ReachingDefinitions returns, for every statement, the definitions of each
// variable that may reach it.
func ReachingDefinitions(fn *Func) map[*Stmt]DefSet {
	r := reaching{}
	ins := Solve[DefSet](fn, r, DefSet{})
	res := map[*Stmt]DefSet{}
	for _, b := range fn.Blocks {
		cur := r.Join(ins[b], DefSet{})
		for _, s := range b.Stmts {
			res[s] = r.Join(cur, DefSet{})
			cur = r.Transfer(&Block{Stmts: []*Stmt{s}}, cur)
		}
	}
	return res
}
