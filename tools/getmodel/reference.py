"""Writes internal/ai/model/ref.json: token ids and embeddings for the test
sentences, computed by the original model in the sentence-transformers
library. tat-ai's Go encoder is tested against this file.

One time, in a throwaway virtual environment:

    python3 -m venv /tmp/st && /tmp/st/bin/pip install sentence-transformers
    /tmp/st/bin/python tools/getmodel/reference.py
    rm -rf /tmp/st
"""
import json
import os
import sys

from sentence_transformers import SentenceTransformer

SENTENCES = [
    "login page",
    "software update download",
    "www.google.com",
    "a1b2c3d4e5f60718293a4b5c6d7e8f90.t.evil-tunnel.com",
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36",
    "curl/8.4.0",
    "python-requests/2.31.0",
    "GET /files/update.exe",
    "POST /wp-login.php",
    "/api/v1/users?id=1' OR '1'='1",
    "cloudflare-dns.com",
    "secure-login.example",
    "Café naïve résumé",
    "UPPER case and MiXeD",
    "a\tb\nc  d",
    "東京 tokyo",
    "",
    "x" * 120,
    "the quick brown fox jumps over the lazy dog",
    "PowerShell/7.4 WindowsPowerShell",
]

here = os.path.dirname(os.path.abspath(__file__))
out = os.path.join(here, "..", "..", "internal", "ai", "model", "ref.json")
model = SentenceTransformer("sentence-transformers/all-MiniLM-L6-v2", device="cpu")
model.max_seq_length = 64  # tat's MaxTokens
emb = model.encode(SENTENCES, normalize_embeddings=False, convert_to_numpy=True)
cases = []
for s, e in zip(SENTENCES, emb):
    ids = model.tokenizer(s, truncation=True, max_length=64)["input_ids"]
    cases.append({"text": s, "ids": ids, "embedding": [float(v) for v in e]})
with open(out, "w") as f:
    json.dump({"model": "sentence-transformers/all-MiniLM-L6-v2", "cases": cases}, f, indent=1)
print("wrote", os.path.normpath(out), "with", len(cases), "sentences", file=sys.stderr)
