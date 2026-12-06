package secrets

// prefilter is an Aho-Corasick automaton over the rules' keywords. One pass
// over a line finds every keyword it contains, so a line with none (the vast
// majority) is rejected without running any regex.
type prefilter struct {
	dfa    [][256]int32 // dense transition table (failure links resolved)
	next   []map[byte]int32
	fail   []int32
	out    [][]int // rule indexes ending at each state
	always []int   // rules without keywords
	nRules int
}

func newPrefilter(rules []*Rule) *prefilter {
	p := &prefilter{next: []map[byte]int32{{}}, fail: []int32{0}, out: [][]int{nil}, nRules: len(rules)}
	for ri, r := range rules {
		if len(r.Keywords) == 0 {
			p.always = append(p.always, ri)
			continue
		}
		for _, kw := range r.Keywords {
			s := int32(0)
			for i := 0; i < len(kw); i++ {
				c := kw[i]
				n, ok := p.next[s][c]
				if !ok {
					n = int32(len(p.next))
					p.next = append(p.next, map[byte]int32{})
					p.fail = append(p.fail, 0)
					p.out = append(p.out, nil)
					p.next[s][c] = n
				}
				s = n
			}
			p.out[s] = append(p.out[s], ri)
		}
	}
	// BFS to set failure links and merge outputs.
	queue := make([]int32, 0, len(p.next))
	for _, n := range p.next[0] {
		queue = append(queue, n)
	}
	for len(queue) > 0 {
		s := queue[0]
		queue = queue[1:]
		for c, n := range p.next[s] {
			queue = append(queue, n)
			f := p.fail[s]
			for {
				if t, ok := p.next[f][c]; ok && t != n {
					p.fail[n] = t
					break
				}
				if f == 0 {
					break
				}
				f = p.fail[f]
			}
			p.out[n] = append(p.out[n], p.out[p.fail[n]]...)
		}
	}
	// Resolve failure links into a dense table so the hot loop is one array
	// lookup per byte. States are numbered in BFS order only for the trie,
	// so compute rows recursively through fail (fail[s] < s is not guaranteed).
	p.dfa = make([][256]int32, len(p.next))
	done := make([]bool, len(p.next))
	var row func(s int32)
	row = func(s int32) {
		if done[s] {
			return
		}
		if s != 0 {
			row(p.fail[s])
		}
		for c := range 256 {
			if n, ok := p.next[s][byte(c)]; ok {
				p.dfa[s][c] = n
			} else if s != 0 {
				p.dfa[s][c] = p.dfa[p.fail[s]][c]
			}
		}
		done[s] = true
	}
	for s := range p.next {
		row(int32(s)) //nolint:gosec // state count is small
	}
	p.next = nil
	return p
}

// candidates writes into hit which rules may match line (ASCII-lowercased
// on the fly) and returns them. hit must have length nRules and be reset by
// the caller.
func (p *prefilter) candidates(line []byte, hit []bool, dst []int) []int {
	dst = append(dst[:0], p.always...)
	s := int32(0)
	for _, c := range line {
		if 'A' <= c && c <= 'Z' {
			c += 'a' - 'A'
		}
		s = p.dfa[s][c]
		for _, ri := range p.out[s] {
			if !hit[ri] {
				hit[ri] = true
				dst = append(dst, ri)
			}
		}
	}
	for _, ri := range dst {
		hit[ri] = false
	}
	return dst
}
