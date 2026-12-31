package classifier

import "math"

const (
	buckets, maxHostLen, maxPerClass = 2048, 253, 1024
	epochs, minHits                  = 60, 2
	learnRate, l2Reg, minMargin      = 3.0, 0.01, 0.7
)

type feat struct {
	idx uint16
	val float64
}

// Model is a deterministic offline linear logistic classifier over hostname trigrams.
type Model struct {
	w [buckets]float64
}

// Train fits a class-balanced binary model on normalized lowercase hostnames.
// It returns nil when either class has fewer than two usable hosts.
func Train(allowed, denied []string) *Model {
	pos, neg := extract(allowed), extract(denied)
	if len(pos) < 2 || len(neg) < 2 {
		return nil
	}
	m := &Model{}
	var grad [buckets]float64
	step := func(list [][]feat, y float64) {
		cw := 0.5 / float64(len(list))
		for _, fs := range list {
			z := 0.0
			for _, f := range fs {
				z += m.w[f.idx] * f.val
			}
			err := cw * (1/(1+math.Exp(-z)) - y)
			for _, f := range fs {
				grad[f.idx] += err * f.val
			}
		}
	}
	for range epochs {
		clear(grad[:])
		step(pos, 1)
		step(neg, 0)
		for i := range m.w {
			m.w[i] -= learnRate * (grad[i] + l2Reg*m.w[i])
		}
	}
	return m
}

// Hint returns "allow-like", "deny-like", or "unknown" when nil or low signal.
func (m *Model) Hint(host string) string {
	if m == nil {
		return "unknown"
	}
	z, hits := 0.0, 0
	for _, f := range features(host) {
		if w := m.w[f.idx]; w != 0 {
			hits++
			z += w * f.val
		}
	}
	if hits < minHits || math.Abs(z) < minMargin {
		return "unknown"
	}
	if z > 0 {
		return "allow-like"
	}
	return "deny-like"
}

func extract(hosts []string) [][]feat {
	hosts = hosts[:min(len(hosts), maxPerClass)]
	out := make([][]feat, 0, len(hosts))
	for _, h := range hosts {
		if fs := features(h); len(fs) > 0 {
			out = append(out, fs)
		}
	}
	return out
}

func features(host string) []feat {
	if host == "" {
		return nil
	}
	s := "^" + host[:min(len(host), maxHostLen)] + "$"
	var acc [buckets]int16
	out := make([]feat, 0, len(s)-2)
	for i := 0; i+3 <= len(s); i++ {
		h := (uint32(s[i])<<16 | uint32(s[i+1])<<8 | uint32(s[i+2])) ^ 0x9e3779b9
		h = (h ^ h>>16) * 0x85ebca6b
		h = (h ^ h>>13) * 0xc2b2ae35
		h ^= h >> 16
		idx := uint16(h & (buckets - 1))
		if acc[idx] == 0 {
			out = append(out, feat{idx: idx})
		}
		acc[idx] += 1 - 2*int16((h>>16)&1)
	}
	n, sumSq := 0, 0.0
	for _, f := range out {
		if v := float64(acc[f.idx]); v != 0 {
			acc[f.idx] = 0
			sumSq += v * v
			out[n] = feat{f.idx, v}
			n++
		}
	}
	if n == 0 {
		return nil
	}
	inv := 1 / math.Sqrt(sumSq)
	for i := range n {
		out[i].val *= inv
	}
	return out[:n]
}
