#!/usr/bin/env python3
"""Build-time: pre-compute normalized corpus vectors with llama-embedding.

Reads the RAG corpus, embeds each chunk once with the bundled mini-embedder,
and writes corpus.vec.json for the runtime assistant. Stdlib only. Invoked by
scripts/bundle-ai.sh via environment variables:

  LLAMA_EMBED_BIN  path to the llama-embedding executable (shared libs beside it)
  EMBED_MODEL      path to the embedder GGUF
  CORPUS           path to corpus.jsonl
  OUT              path to write corpus.vec.json

Exit non-zero on any problem so the caller can fall back to lexical retrieval.
"""
import hashlib
import json
import math
import os
import subprocess
import sys
import tempfile

BIN = os.environ["LLAMA_EMBED_BIN"]
MODEL = os.environ["EMBED_MODEL"]
CORPUS = os.environ["CORPUS"]
OUT = os.environ["OUT"]


def main() -> int:
    raw = open(CORPUS, "rb").read()
    chunks = []
    for line in raw.decode("utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        d = json.loads(line)
        text = (d.get("title", "") + ". " + d.get("text", "")).replace("\n", " ").strip()
        chunks.append((d["id"], text))
    if not chunks:
        print("rag_precompute: empty corpus", file=sys.stderr)
        return 1

    with tempfile.NamedTemporaryFile("w", suffix=".txt", delete=False, encoding="utf-8") as f:
        for _cid, text in chunks:
            f.write(text + "\n")
        prompts = f.name
    try:
        env = {**os.environ, "LD_LIBRARY_PATH": os.path.dirname(os.path.abspath(BIN))}
        res = subprocess.run(
            [BIN, "-m", MODEL, "-f", prompts, "--embd-output-format", "json",
             "--embd-normalize", "2", "-c", "512", "--no-warmup"],
            capture_output=True, text=True, timeout=600, env=env)
    finally:
        os.unlink(prompts)
    if res.returncode != 0:
        print("rag_precompute: llama-embedding failed:\n" + res.stderr[-800:], file=sys.stderr)
        return 1
    try:
        data = json.loads(res.stdout)["data"]
    except Exception as e:
        print(f"rag_precompute: cannot parse output ({e})", file=sys.stderr)
        return 1
    data.sort(key=lambda r: r.get("index", 0))
    if len(data) != len(chunks):
        print(f"rag_precompute: got {len(data)} vectors for {len(chunks)} chunks", file=sys.stderr)
        return 1

    ids, vectors = [], []
    for (cid, _t), row in zip(chunks, data):
        v = [float(x) for x in row["embedding"]]
        n = math.sqrt(sum(x * x for x in v)) or 1.0
        ids.append(cid)
        vectors.append([round(x / n, 6) for x in v])

    out = {
        "model": os.path.basename(MODEL),
        "hash": hashlib.sha256(raw).hexdigest(),
        "dims": len(vectors[0]),
        "ids": ids,
        "vectors": vectors,
    }
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    with open(OUT, "w", encoding="utf-8") as fh:
        json.dump(out, fh, separators=(",", ":"))
    print(f"rag_precompute: wrote {len(ids)} vectors ({out['dims']}d) -> {OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
