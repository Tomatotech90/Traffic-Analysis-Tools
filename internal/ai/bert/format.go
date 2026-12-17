package bert

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"sort"
	"strings"
)

// Config is the encoder shape.
type Config struct {
	Hidden    int     `json:"hidden"`
	Layers    int     `json:"layers"`
	Heads     int     `json:"heads"`
	Inter     int     `json:"inter"`
	MaxPos    int     `json:"max_pos"`
	TypeVocab int     `json:"type_vocab"`
	Vocab     int     `json:"vocab"`
	Eps       float64 `json:"eps"`
}

// Tensor is one named array in float32.
type Tensor struct {
	Name  string
	Shape []int
	Data  []float32
}

// ---------- safetensors (the Hugging Face file) ----------

// ReadSafetensors reads every tensor of a .safetensors file, converting
// F16 and BF16 to float32.
func ReadSafetensors(b []byte) (map[string]*Tensor, error) {
	if len(b) < 8 {
		return nil, errors.New("safetensors: file too short")
	}
	n := binary.LittleEndian.Uint64(b)
	if n > uint64(len(b)-8) || n > 100<<20 {
		return nil, errors.New("safetensors: bad header length")
	}
	var hdr map[string]json.RawMessage
	if err := json.Unmarshal(b[8:8+n], &hdr); err != nil {
		return nil, fmt.Errorf("safetensors header: %w", err)
	}
	data := b[8+n:]
	out := map[string]*Tensor{}
	for name, raw := range hdr {
		if name == "__metadata__" {
			continue
		}
		var info struct {
			Dtype   string   `json:"dtype"`
			Shape   []int    `json:"shape"`
			Offsets [2]int64 `json:"data_offsets"`
		}
		if err := json.Unmarshal(raw, &info); err != nil {
			return nil, fmt.Errorf("safetensors %s: %w", name, err)
		}
		count := 1
		for _, d := range info.Shape {
			count *= d
		}
		lo, hi := info.Offsets[0], info.Offsets[1]
		if lo < 0 || hi < lo || hi > int64(len(data)) {
			return nil, fmt.Errorf("safetensors %s: offsets out of range", name)
		}
		raw := data[lo:hi]
		t := &Tensor{Name: name, Shape: info.Shape, Data: make([]float32, count)}
		switch info.Dtype {
		case "F32":
			if len(raw) != 4*count {
				return nil, fmt.Errorf("safetensors %s: size mismatch", name)
			}
			for i := range t.Data {
				t.Data[i] = math.Float32frombits(binary.LittleEndian.Uint32(raw[4*i:]))
			}
		case "F16":
			if len(raw) != 2*count {
				return nil, fmt.Errorf("safetensors %s: size mismatch", name)
			}
			for i := range t.Data {
				t.Data[i] = f16(binary.LittleEndian.Uint16(raw[2*i:]))
			}
		case "BF16":
			if len(raw) != 2*count {
				return nil, fmt.Errorf("safetensors %s: size mismatch", name)
			}
			for i := range t.Data {
				t.Data[i] = math.Float32frombits(uint32(binary.LittleEndian.Uint16(raw[2*i:])) << 16)
			}
		default:
			continue // integer buffers such as position_ids are not weights
		}
		out[strings.TrimPrefix(name, "bert.")] = t
	}
	return out, nil
}

func f16(h uint16) float32 {
	sign := uint32(h>>15) << 31
	exp := int(h>>10) & 0x1f
	frac := uint32(h & 0x3ff)
	switch {
	case exp == 0:
		if frac == 0 {
			return math.Float32frombits(sign)
		}
		v := float32(frac) / 1024 / 16384 // subnormal: frac * 2^-24
		if sign != 0 {
			v = -v
		}
		return v
	case exp == 31:
		return math.Float32frombits(sign | 0x7f800000 | frac<<13)
	}
	return math.Float32frombits(sign | uint32(exp-15+127)<<23 | frac<<13)
}

// ---------- tat model file ----------

// File layout: "TATM" 0x01, uint32 header length, JSON header, then the
// tensors. A float32 tensor is its values; an int8 tensor is one float32
// scale per row followed by the int8 values (symmetric, per row).
var magic = []byte("TATM\x01")

type fileTensor struct {
	Name   string `json:"name"`
	Dtype  string `json:"dtype"` // f32 or i8
	Shape  []int  `json:"shape"`
	Offset int64  `json:"offset"`
	Size   int64  `json:"size"`
}

type fileHeader struct {
	Model   string       `json:"model"`
	Source  string       `json:"source_sha256"`
	Config  Config       `json:"config"`
	Tensors []fileTensor `json:"tensors"`
}

// Quantizable reports the large matrices stored as int8.
func Quantizable(t *Tensor) bool {
	return len(t.Shape) == 2 && strings.HasSuffix(t.Name, ".weight") && !strings.Contains(t.Name, "LayerNorm")
}

// WriteModel writes tensors in the tat format; int8 quantizes the large
// matrices.
func WriteModel(w io.Writer, model, source string, cfg Config, tensors map[string]*Tensor, quant bool) error {
	names := make([]string, 0, len(tensors))
	for n := range tensors {
		names = append(names, n)
	}
	sort.Strings(names)
	var data bytes.Buffer
	hdr := fileHeader{Model: model, Source: source, Config: cfg}
	for _, n := range names {
		t := tensors[n]
		ft := fileTensor{Name: n, Dtype: "f32", Shape: t.Shape, Offset: int64(data.Len())}
		if quant && Quantizable(t) {
			ft.Dtype = "i8"
			rows, cols := t.Shape[0], t.Shape[1]
			q := make([]byte, rows*cols)
			for r := 0; r < rows; r++ {
				row := t.Data[r*cols : (r+1)*cols]
				var m float32
				for _, v := range row {
					m = max(m, float32(math.Abs(float64(v))))
				}
				scale := m / 127
				binary.Write(&data, binary.LittleEndian, scale)
				for c, v := range row {
					var x float32
					if scale > 0 {
						x = v / scale
					}
					q[r*cols+c] = byte(int8(max(-127, min(127, math.Round(float64(x))))))
				}
			}
			data.Write(q)
		} else {
			binary.Write(&data, binary.LittleEndian, t.Data)
		}
		ft.Size = int64(data.Len()) - ft.Offset
		hdr.Tensors = append(hdr.Tensors, ft)
	}
	hj, err := json.Marshal(hdr)
	if err != nil {
		return err
	}
	if _, err := w.Write(magic); err != nil {
		return err
	}
	if err := binary.Write(w, binary.LittleEndian, uint32(len(hj))); err != nil {
		return err
	}
	if _, err := w.Write(hj); err != nil {
		return err
	}
	_, err = w.Write(data.Bytes())
	return err
}

// readModel parses a tat model file into float32 tensors.
func readModel(b []byte) (*fileHeader, map[string]*Tensor, error) {
	if !bytes.HasPrefix(b, magic) || len(b) < len(magic)+4 {
		return nil, nil, errors.New("not a tat model file")
	}
	n := int(binary.LittleEndian.Uint32(b[len(magic):]))
	start := len(magic) + 4
	if n > len(b)-start {
		return nil, nil, errors.New("model header length out of range")
	}
	var hdr fileHeader
	if err := json.Unmarshal(b[start:start+n], &hdr); err != nil {
		return nil, nil, fmt.Errorf("model header: %w", err)
	}
	data := b[start+n:]
	out := map[string]*Tensor{}
	for _, ft := range hdr.Tensors {
		count := 1
		for _, d := range ft.Shape {
			count *= d
		}
		if ft.Offset < 0 || ft.Size < 0 || ft.Offset+ft.Size > int64(len(data)) {
			return nil, nil, fmt.Errorf("tensor %s out of range", ft.Name)
		}
		raw := data[ft.Offset : ft.Offset+ft.Size]
		t := &Tensor{Name: ft.Name, Shape: ft.Shape, Data: make([]float32, count)}
		switch ft.Dtype {
		case "f32":
			if len(raw) != 4*count {
				return nil, nil, fmt.Errorf("tensor %s: size mismatch", ft.Name)
			}
			for i := range t.Data {
				t.Data[i] = math.Float32frombits(binary.LittleEndian.Uint32(raw[4*i:]))
			}
		case "i8":
			if len(ft.Shape) != 2 {
				return nil, nil, fmt.Errorf("tensor %s: int8 needs 2 dimensions", ft.Name)
			}
			rows, cols := ft.Shape[0], ft.Shape[1]
			if len(raw) != 4*rows+rows*cols {
				return nil, nil, fmt.Errorf("tensor %s: size mismatch", ft.Name)
			}
			q := raw[4*rows:]
			for r := 0; r < rows; r++ {
				s := math.Float32frombits(binary.LittleEndian.Uint32(raw[4*r:]))
				for c := 0; c < cols; c++ {
					t.Data[r*cols+c] = float32(int8(q[r*cols+c])) * s
				}
			}
		default:
			return nil, nil, fmt.Errorf("tensor %s: unknown type %s", ft.Name, ft.Dtype)
		}
		out[ft.Name] = t
	}
	return &hdr, out, nil
}
