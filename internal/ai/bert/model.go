package bert

import (
	"fmt"
	"math"
	"runtime"
	"sync"
)

// MaxTokens is the longest input in tokens ([CLS] and [SEP] included).
// Items tat embeds (names, paths, user agents) are short; the cap keeps
// the cost per item bounded.
const MaxTokens = 64

type linear struct {
	w   []float32 // [out][in], row major (the PyTorch layout)
	b   []float32
	in  int
	out int
}

type layerNorm struct{ g, b []float32 }

type layer struct {
	q, k, v, o  linear
	ln1         layerNorm
	inter, outp linear
	ln2         layerNorm
}

// Model is a loaded encoder.
type Model struct {
	Name   string
	Source string // sha256 of the original weights file
	cfg    Config
	word   []float32
	pos    []float32
	typ    []float32
	embLN  layerNorm
	layers []layer
	tok    *Tokenizer
}

// Load reads a tat model file and its vocabulary.
func Load(modelFile []byte, tok *Tokenizer) (*Model, error) {
	hdr, ts, err := readModel(modelFile)
	if err != nil {
		return nil, err
	}
	c := hdr.Config
	if c.Hidden <= 0 || c.Heads <= 0 || c.Hidden%c.Heads != 0 || c.Layers <= 0 || c.Inter <= 0 || c.MaxPos < MaxTokens {
		return nil, fmt.Errorf("model config not usable: %+v", c)
	}
	if tok.Size() != c.Vocab {
		return nil, fmt.Errorf("vocabulary has %d tokens, model expects %d", tok.Size(), c.Vocab)
	}
	m := &Model{Name: hdr.Model, Source: hdr.Source, cfg: c, tok: tok}
	get := func(name string, shape ...int) ([]float32, error) {
		t := ts[name]
		if t == nil {
			return nil, fmt.Errorf("model has no tensor %s", name)
		}
		if len(t.Shape) != len(shape) {
			return nil, fmt.Errorf("tensor %s has shape %v, want %v", name, t.Shape, shape)
		}
		for i := range shape {
			if t.Shape[i] != shape[i] {
				return nil, fmt.Errorf("tensor %s has shape %v, want %v", name, t.Shape, shape)
			}
		}
		return t.Data, nil
	}
	var errs []error
	must := func(name string, shape ...int) []float32 {
		d, err := get(name, shape...)
		if err != nil {
			errs = append(errs, err)
		}
		return d
	}
	lin := func(p string, out, in int) linear {
		return linear{w: must(p+".weight", out, in), b: must(p+".bias", out), in: in, out: out}
	}
	ln := func(p string, n int) layerNorm {
		return layerNorm{g: must(p+".weight", n), b: must(p+".bias", n)}
	}
	h := c.Hidden
	m.word = must("embeddings.word_embeddings.weight", c.Vocab, h)
	m.pos = must("embeddings.position_embeddings.weight", c.MaxPos, h)
	m.typ = must("embeddings.token_type_embeddings.weight", c.TypeVocab, h)
	m.embLN = ln("embeddings.LayerNorm", h)
	for i := 0; i < c.Layers; i++ {
		p := fmt.Sprintf("encoder.layer.%d.", i)
		m.layers = append(m.layers, layer{
			q: lin(p+"attention.self.query", h, h), k: lin(p+"attention.self.key", h, h),
			v: lin(p+"attention.self.value", h, h), o: lin(p+"attention.output.dense", h, h),
			ln1:   ln(p+"attention.output.LayerNorm", h),
			inter: lin(p+"intermediate.dense", c.Inter, h), outp: lin(p+"output.dense", h, c.Inter),
			ln2: ln(p+"output.LayerNorm", h),
		})
	}
	if len(errs) > 0 {
		return nil, errs[0]
	}
	return m, nil
}

// Dim is the embedding size.
func (m *Model) Dim() int { return m.cfg.Hidden }

// Tokenizer returns the model's tokenizer.
func (m *Model) Tokenizer() *Tokenizer { return m.tok }

func dot(a, b []float32) float32 {
	var s0, s1, s2, s3 float32
	n := len(a)
	b = b[:n]
	i := 0
	for ; i+8 <= n; i += 8 {
		s0 += a[i]*b[i] + a[i+4]*b[i+4]
		s1 += a[i+1]*b[i+1] + a[i+5]*b[i+5]
		s2 += a[i+2]*b[i+2] + a[i+6]*b[i+6]
		s3 += a[i+3]*b[i+3] + a[i+7]*b[i+7]
	}
	for ; i < n; i++ {
		s0 += a[i] * b[i]
	}
	return s0 + s1 + s2 + s3
}

// apply computes y = x W^T + b for n rows. Rows are taken four at a time
// and outputs two at a time, so each loaded value is used several times
// (eight sums per step instead of one).
func (l *linear) apply(x, y []float32, n int) {
	in, out := l.in, l.out
	t := 0
	for ; t+4 <= n; t += 4 {
		x0 := x[t*in : (t+1)*in]
		x1 := x[(t+1)*in : (t+2)*in]
		x2 := x[(t+2)*in : (t+3)*in]
		x3 := x[(t+3)*in : (t+4)*in]
		o := 0
		for ; o+2 <= out; o += 2 {
			w0 := l.w[o*in : (o+1)*in]
			w1 := l.w[(o+1)*in : (o+2)*in]
			w1, y0, y1, y2, y3 := w1[:len(w0)], x0[:len(w0)], x1[:len(w0)], x2[:len(w0)], x3[:len(w0)]
			var a00, a01, a10, a11, a20, a21, a30, a31 float32
			for i, wa := range w0 {
				wb := w1[i]
				v0, v1, v2, v3 := y0[i], y1[i], y2[i], y3[i]
				a00 += v0 * wa
				a01 += v0 * wb
				a10 += v1 * wa
				a11 += v1 * wb
				a20 += v2 * wa
				a21 += v2 * wb
				a30 += v3 * wa
				a31 += v3 * wb
			}
			b0, b1 := l.b[o], l.b[o+1]
			y[t*out+o], y[t*out+o+1] = a00+b0, a01+b1
			y[(t+1)*out+o], y[(t+1)*out+o+1] = a10+b0, a11+b1
			y[(t+2)*out+o], y[(t+2)*out+o+1] = a20+b0, a21+b1
			y[(t+3)*out+o], y[(t+3)*out+o+1] = a30+b0, a31+b1
		}
		for ; o < out; o++ {
			w := l.w[o*in : (o+1)*in]
			for r := 0; r < 4; r++ {
				y[(t+r)*out+o] = dot(x[(t+r)*in:(t+r+1)*in], w) + l.b[o]
			}
		}
	}
	for ; t < n; t++ {
		xr := x[t*in : (t+1)*in]
		yr := y[t*out : (t+1)*out]
		for o := 0; o < out; o++ {
			yr[o] = dot(xr, l.w[o*in:(o+1)*in]) + l.b[o]
		}
	}
}

func (ln *layerNorm) apply(x []float32, n, h int, eps float64) {
	for t := 0; t < n; t++ {
		r := x[t*h : (t+1)*h]
		var mean float64
		for _, v := range r {
			mean += float64(v)
		}
		mean /= float64(h)
		var vr float64
		for _, v := range r {
			d := float64(v) - mean
			vr += d * d
		}
		inv := 1 / math.Sqrt(vr/float64(h)+eps)
		for i, v := range r {
			r[i] = float32((float64(v)-mean)*inv)*ln.g[i] + ln.b[i]
		}
	}
}

func gelu(x float32) float32 {
	return float32(0.5 * float64(x) * (1 + math.Erf(float64(x)/math.Sqrt2)))
}

// Forward returns the mean-pooled, L2-normalised embedding of token ids.
func (m *Model) Forward(ids []int32) []float32 {
	c := m.cfg
	h, n, nh := c.Hidden, len(ids), c.Heads
	hd := h / nh
	x := make([]float32, n*h)
	for t, id := range ids {
		if int(id) < 0 || int(id) >= c.Vocab {
			id = m.tok.unk
		}
		r := x[t*h : (t+1)*h]
		w := m.word[int(id)*h : (int(id)+1)*h]
		p := m.pos[t*h : (t+1)*h]
		for i := range r {
			r[i] = w[i] + p[i] + m.typ[i]
		}
	}
	m.embLN.apply(x, n, h, c.Eps)

	q, k, v := make([]float32, n*h), make([]float32, n*h), make([]float32, n*h)
	ctx, tmp := make([]float32, n*h), make([]float32, n*h)
	mid := make([]float32, n*c.Inter)
	scores := make([]float32, n)
	scale := float32(1 / math.Sqrt(float64(hd)))
	for li := range m.layers {
		L := &m.layers[li]
		L.q.apply(x, q, n)
		L.k.apply(x, k, n)
		L.v.apply(x, v, n)
		for hh := 0; hh < nh; hh++ {
			off := hh * hd
			for i := 0; i < n; i++ {
				qi := q[i*h+off : i*h+off+hd]
				mx := float32(math.Inf(-1))
				for j := 0; j < n; j++ {
					s := dot(qi, k[j*h+off:j*h+off+hd]) * scale
					scores[j] = s
					mx = max(mx, s)
				}
				var sum float64
				for j := 0; j < n; j++ {
					e := math.Exp(float64(scores[j] - mx))
					scores[j] = float32(e)
					sum += e
				}
				out := ctx[i*h+off : i*h+off+hd]
				for d := range out {
					out[d] = 0
				}
				inv := float32(1 / sum)
				for j := 0; j < n; j++ {
					p := scores[j] * inv
					vj := v[j*h+off : j*h+off+hd]
					for d := range out {
						out[d] += p * vj[d]
					}
				}
			}
		}
		L.o.apply(ctx, tmp, n)
		for i := range x {
			x[i] += tmp[i]
		}
		L.ln1.apply(x, n, h, c.Eps)
		L.inter.apply(x, mid, n)
		for i, val := range mid {
			mid[i] = gelu(val)
		}
		L.outp.apply(mid, tmp, n)
		for i := range x {
			x[i] += tmp[i]
		}
		L.ln2.apply(x, n, h, c.Eps)
	}
	// Mean pooling over every token (sentence-transformers includes [CLS]
	// and [SEP]), then L2 normalisation.
	out := make([]float32, h)
	for t := 0; t < n; t++ {
		for i := 0; i < h; i++ {
			out[i] += x[t*h+i]
		}
	}
	var norm float64
	for i := range out {
		out[i] /= float32(n)
		norm += float64(out[i]) * float64(out[i])
	}
	norm = math.Sqrt(norm)
	if norm > 0 {
		for i := range out {
			out[i] = float32(float64(out[i]) / norm)
		}
	}
	return out
}

// Embed tokenizes and embeds one text.
func (m *Model) Embed(text string) []float32 {
	return m.Forward(m.tok.Encode(text, MaxTokens))
}

// EmbedAll embeds many texts on all CPU cores. progress, if set, is called
// with the number done so far.
func (m *Model) EmbedAll(texts []string, progress func(done int)) [][]float32 {
	out := make([][]float32, len(texts))
	workers := runtime.NumCPU()
	var wg sync.WaitGroup
	var mu sync.Mutex
	next, done := 0, 0
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				mu.Lock()
				i := next
				next++
				mu.Unlock()
				if i >= len(texts) {
					return
				}
				out[i] = m.Embed(texts[i])
				if progress != nil {
					mu.Lock()
					done++
					d := done
					mu.Unlock()
					if d%256 == 0 || d == len(texts) {
						progress(d)
					}
				}
			}
		}()
	}
	wg.Wait()
	return out
}

// Cosine of two normalised vectors.
func Cosine(a, b []float32) float32 { return dot(a, b) }
