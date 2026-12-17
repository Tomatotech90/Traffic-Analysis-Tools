// Package bert runs a BERT sentence-embedding model (all-MiniLM-L6-v2) in
// pure Go: the uncased WordPiece tokenizer, the transformer encoder, and
// mean pooling with L2 normalisation, as sentence-transformers does.
package bert

import (
	"bufio"
	"fmt"
	"io"
	"strings"
	"unicode"
)

// Special tokens of the uncased BERT vocabulary.
const (
	tokPad = "[PAD]"
	tokUnk = "[UNK]"
	tokCLS = "[CLS]"
	tokSEP = "[SEP]"
)

const maxWordChars = 100 // longer words become [UNK], as in BERT

// Tokenizer is BERT's uncased WordPiece tokenizer.
type Tokenizer struct {
	vocab              map[string]int32
	unk, cls, sep, pad int32
}

// NewTokenizer reads vocab.txt (one token per line, id = line number).
func NewTokenizer(r io.Reader) (*Tokenizer, error) {
	t := &Tokenizer{vocab: map[string]int32{}}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 1<<16), 1<<16)
	var id int32
	for sc.Scan() {
		tok := strings.TrimRight(sc.Text(), "\r")
		if _, dup := t.vocab[tok]; !dup {
			t.vocab[tok] = id
		}
		id++
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	var ok bool
	for _, s := range []struct {
		name string
		dst  *int32
	}{{tokUnk, &t.unk}, {tokCLS, &t.cls}, {tokSEP, &t.sep}, {tokPad, &t.pad}} {
		if *s.dst, ok = t.vocab[s.name]; !ok {
			return nil, fmt.Errorf("vocabulary has no %s", s.name)
		}
	}
	return t, nil
}

// Size is the vocabulary size.
func (t *Tokenizer) Size() int { return len(t.vocab) }

func isWhitespace(r rune) bool {
	return r == ' ' || r == '\t' || r == '\n' || r == '\r' || unicode.Is(unicode.Zs, r)
}

func isControl(r rune) bool {
	if r == '\t' || r == '\n' || r == '\r' {
		return false
	}
	// Python's unicodedata category "C*": Cc, Cf, Cs, Co and unassigned.
	if unicode.In(r, unicode.Cc, unicode.Cf, unicode.Cs, unicode.Co) {
		return true
	}
	return !unicode.In(r, unicode.L, unicode.M, unicode.N, unicode.P, unicode.S, unicode.Z)
}

func isPunct(r rune) bool {
	if (r >= 33 && r <= 47) || (r >= 58 && r <= 64) || (r >= 91 && r <= 96) || (r >= 123 && r <= 126) {
		return true
	}
	return unicode.IsPunct(r)
}

func isCJK(r rune) bool {
	return (r >= 0x4E00 && r <= 0x9FFF) || (r >= 0x3400 && r <= 0x4DBF) || (r >= 0x20000 && r <= 0x2A6DF) ||
		(r >= 0x2A700 && r <= 0x2B73F) || (r >= 0x2B740 && r <= 0x2B81F) || (r >= 0x2B820 && r <= 0x2CEAF) ||
		(r >= 0xF900 && r <= 0xFAFF) || (r >= 0x2F800 && r <= 0x2FA1F)
}

// basic splits text into words the way BERT's BasicTokenizer does with
// do_lower_case: clean, space out CJK characters, lowercase, strip
// accents, and split off punctuation.
func basic(text string) []string {
	var b strings.Builder
	for _, r := range text {
		switch {
		case r == 0 || r == 0xFFFD || isControl(r):
		case isWhitespace(r):
			b.WriteByte(' ')
		case isCJK(r):
			b.WriteByte(' ')
			b.WriteRune(r)
			b.WriteByte(' ')
		default:
			b.WriteRune(r)
		}
	}
	var out []string
	for _, w := range strings.Fields(b.String()) {
		w = strings.ToLower(w)
		var s strings.Builder
		for _, r := range w {
			if a, ok := accents[r]; ok {
				s.WriteString(a)
			} else if !unicode.Is(unicode.Mn, r) {
				s.WriteRune(r)
			}
		}
		// split on punctuation
		cur := []rune{}
		for _, r := range s.String() {
			if isPunct(r) {
				if len(cur) > 0 {
					out = append(out, string(cur))
					cur = cur[:0]
				}
				out = append(out, string(r))
				continue
			}
			cur = append(cur, r)
		}
		if len(cur) > 0 {
			out = append(out, string(cur))
		}
	}
	return out
}

// wordpiece splits one word into vocabulary pieces, longest match first.
func (t *Tokenizer) wordpiece(w string, out []int32) []int32 {
	runes := []rune(w)
	if len(runes) > maxWordChars {
		return append(out, t.unk)
	}
	start := len(out)
	for i := 0; i < len(runes); {
		j := len(runes)
		found := int32(-1)
		for ; j > i; j-- {
			sub := string(runes[i:j])
			if i > 0 {
				sub = "##" + sub
			}
			if id, ok := t.vocab[sub]; ok {
				found = id
				break
			}
		}
		if found < 0 {
			return append(out[:start], t.unk)
		}
		out = append(out, found)
		i = j
	}
	return out
}

// Encode returns [CLS] tokens [SEP], cut to at most maxLen ids in total.
func (t *Tokenizer) Encode(text string, maxLen int) []int32 {
	ids := []int32{t.cls}
	for _, w := range basic(text) {
		ids = t.wordpiece(w, ids)
		if len(ids) >= maxLen-1 {
			ids = ids[:maxLen-1]
			break
		}
	}
	return append(ids, t.sep)
}
