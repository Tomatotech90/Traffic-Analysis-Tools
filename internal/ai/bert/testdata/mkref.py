"""Builds a tiny random BERT and the expected outputs with an independent
numpy implementation, so the Go encoder can be checked without the real
model. Output: tiny.safetensors, vocab.txt, ref.json (in this folder).

python3 internal/ai/bert/testdata/mkref.py
"""
import json, math, os, struct, unicodedata
import numpy as np

here = os.path.dirname(os.path.abspath(__file__))
rng = np.random.default_rng(7)
H, NH, L, I, P, TV = 32, 4, 2, 64, 64, 2

vocab = ["[PAD]", "[UNK]", "[CLS]", "[SEP]", "[MASK]", ",", ".", "!", "/", ":", "-", "?", "=",
         "the", "login", "page", "update", "download", "evil", "tunnel", "com", "www", "example", "http",
         "get", "post", "un", "##aff", "##able", "##s", "##ing", "run", "cafe", "a", "b", "c", "1", "2",
         "##1", "##2", "##a", "##b", "##c", "exe", "cur", "##l", "naive", "resume", "x", "##x", "zz"]
V = len(vocab)
with open(os.path.join(here, "vocab.txt"), "w") as f:
    f.write("\n".join(vocab) + "\n")

def w(*shape, s=0.2):
    return (rng.standard_normal(shape) * s).astype(np.float32)

T = {}
T["embeddings.word_embeddings.weight"] = w(V, H)
T["embeddings.position_embeddings.weight"] = w(P, H)
T["embeddings.token_type_embeddings.weight"] = w(TV, H)
T["embeddings.LayerNorm.weight"] = (1 + w(H, s=0.1))
T["embeddings.LayerNorm.bias"] = w(H, s=0.1)
for l in range(L):
    p = "encoder.layer.%d." % l
    for n in ["attention.self.query", "attention.self.key", "attention.self.value", "attention.output.dense"]:
        T[p + n + ".weight"] = w(H, H); T[p + n + ".bias"] = w(H, s=0.05)
    T[p + "attention.output.LayerNorm.weight"] = 1 + w(H, s=0.1); T[p + "attention.output.LayerNorm.bias"] = w(H, s=0.1)
    T[p + "intermediate.dense.weight"] = w(I, H); T[p + "intermediate.dense.bias"] = w(I, s=0.05)
    T[p + "output.dense.weight"] = w(H, I); T[p + "output.dense.bias"] = w(H, s=0.05)
    T[p + "output.LayerNorm.weight"] = 1 + w(H, s=0.1); T[p + "output.LayerNorm.bias"] = w(H, s=0.1)

# safetensors: some names with the "bert." prefix, one tensor in F16 and
# one in BF16 to exercise the conversions, plus an int64 buffer to skip.
f16name = "encoder.layer.1.intermediate.dense.bias"
bf16name = "encoder.layer.0.attention.output.dense.bias"
T[f16name] = T[f16name].astype(np.float16).astype(np.float32)
bf = (T[bf16name].view(np.uint32) >> 16).astype(np.uint16)
T[bf16name] = (bf.astype(np.uint32) << 16).view(np.float32)
hdr, blobs, off = {}, [], 0
for name, arr in sorted(T.items()):
    key = ("bert." + name) if "layer.1" in name else name
    if name == f16name:
        raw, dt = arr.astype(np.float16).tobytes(), "F16"
    elif name == bf16name:
        raw, dt = bf.tobytes(), "BF16"
    else:
        raw, dt = arr.astype("<f4").tobytes(), "F32"
    hdr[key] = {"dtype": dt, "shape": list(arr.shape), "data_offsets": [off, off + len(raw)]}
    blobs.append(raw); off += len(raw)
pid = np.arange(P, dtype=np.int64).tobytes()
hdr["embeddings.position_ids"] = {"dtype": "I64", "shape": [1, P], "data_offsets": [off, off + len(pid)]}
blobs.append(pid); off += len(pid)
hdr["__metadata__"] = {"format": "pt"}
hj = json.dumps(hdr).encode()
with open(os.path.join(here, "tiny.safetensors"), "wb") as f:
    f.write(struct.pack("<Q", len(hj))); f.write(hj); f.write(b"".join(blobs))

# --- independent tokenizer (BERT BasicTokenizer + WordPiece, uncased) ---
idx = {t: i for i, t in enumerate(vocab)}
def is_punct(ch):
    cp = ord(ch)
    if 33 <= cp <= 47 or 58 <= cp <= 64 or 91 <= cp <= 96 or 123 <= cp <= 126:
        return True
    return unicodedata.category(ch).startswith("P")
def is_ctrl(ch):
    if ch in "\t\n\r":
        return False
    return unicodedata.category(ch).startswith("C")
def is_ws(ch):
    return ch in " \t\n\r" or unicodedata.category(ch) == "Zs"
def basic(text):
    text = "".join(" " if is_ws(c) else c for c in text if not (ord(c) == 0 or ord(c) == 0xFFFD or is_ctrl(c)))
    out = []
    for tok in text.split():
        tok = tok.lower()
        tok = "".join(c for c in unicodedata.normalize("NFD", tok) if unicodedata.category(c) != "Mn")
        cur = ""
        for c in tok:
            if is_punct(c):
                if cur: out.append(cur); cur = ""
                out.append(c)
            else:
                cur += c
        if cur: out.append(cur)
    return out
def wordpiece(word):
    if len(word) > 100: return [idx["[UNK]"]]
    out, i = [], 0
    while i < len(word):
        j, found = len(word), None
        while j > i:
            sub = word[i:j] if i == 0 else "##" + word[i:j]
            if sub in idx: found = idx[sub]; break
            j -= 1
        if found is None: return [idx["[UNK]"]]
        out.append(found); i = j
    return out
def encode(text, maxlen=64):
    ids = []
    for wd in basic(text): ids += wordpiece(wd)
    return [idx["[CLS]"]] + ids[:maxlen - 2] + [idx["[SEP]"]]

# --- independent encoder (float64) ---
def ln(x, g, b, eps=1e-12):
    m = x.mean(-1, keepdims=True); v = ((x - m) ** 2).mean(-1, keepdims=True)
    return (x - m) / np.sqrt(v + eps) * g + b
def gelu(x):
    return 0.5 * x * (1 + np.vectorize(math.erf)(x / math.sqrt(2)))
def lin(x, p):
    return x @ T[p + ".weight"].astype(np.float64).T + T[p + ".bias"]
def forward(ids):
    n = len(ids)
    x = T["embeddings.word_embeddings.weight"][ids] + T["embeddings.position_embeddings.weight"][:n] + T["embeddings.token_type_embeddings.weight"][0]
    x = ln(x.astype(np.float64), T["embeddings.LayerNorm.weight"], T["embeddings.LayerNorm.bias"])
    hd = H // NH
    for l in range(L):
        p = "encoder.layer.%d." % l
        q, k, v = lin(x, p + "attention.self.query"), lin(x, p + "attention.self.key"), lin(x, p + "attention.self.value")
        ctx = np.zeros_like(x)
        for h in range(NH):
            s = slice(h * hd, (h + 1) * hd)
            sc = q[:, s] @ k[:, s].T / math.sqrt(hd)
            sc = np.exp(sc - sc.max(-1, keepdims=True)); sc /= sc.sum(-1, keepdims=True)
            ctx[:, s] = sc @ v[:, s]
        x = ln(x + lin(ctx, p + "attention.output.dense"), T[p + "attention.output.LayerNorm.weight"], T[p + "attention.output.LayerNorm.bias"])
        x = ln(x + lin(gelu(lin(x, p + "intermediate.dense")), p + "output.dense"), T[p + "output.LayerNorm.weight"], T[p + "output.LayerNorm.bias"])
    e = x.mean(0)
    return e / np.linalg.norm(e)

texts = ["The login page!", "download update.exe", "evil-tunnel.com", "unaffable runs", "Café naïve résumé",
         "http://www.example.com/get?x=1", "curl", "zzzz qqq", "a\tb\nc", "POST /login", "1, 2, 12, 21",
         "THE  EVIL\u00a0TUNNEL", "x" * 120, "abc" * 30]
cases = []
for t in texts:
    ids = encode(t)
    cases.append({"text": t, "ids": ids, "embedding": [float(v) for v in forward(ids)]})
cfg = {"hidden": H, "layers": L, "heads": NH, "inter": I, "max_pos": P, "type_vocab": TV, "vocab": V, "eps": 1e-12}
with open(os.path.join(here, "ref.json"), "w") as f:
    json.dump({"config": cfg, "cases": cases}, f, indent=1)
print("wrote", len(cases), "cases")
