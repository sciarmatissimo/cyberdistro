"""Grounded retrieval for the local assistant (RAG, no third-party deps).

The assistant answers from a small, curated, authoritative corpus and from
deterministic lookup tables, instead of relying on a tiny model's shaky memory.
This cuts hallucinations and works even with no generative model at all.

Two retrieval paths, best-effort:
  * **Lexical (always available):** a self-contained BM25 ranker over the corpus.
    No model, no binary, no extra RAM — this is the guaranteed baseline.
  * **Semantic (optional):** if a bundled mini-embedder produced per-chunk
    vectors at build time (``/opt/cyberdistro/rag/corpus.vec.json``) and an
    embedder callable is provided, queries are matched by cosine similarity and
    merged with the lexical scores. Falls back to lexical on any problem.

Plus **deterministic tables** (ports, MITRE ATT&CK, a glossary): exact,
hallucination-free facts pulled straight from the query.

Everything here is pure functions over package data, so it is unit-testable and
never raises in normal use.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
from functools import lru_cache

try:
    import importlib.resources as _res
except Exception:  # pragma: no cover
    _res = None

VEC_PATH = os.environ.get("CYBERDISTRO_RAG_VECTORS", "/opt/cyberdistro/rag/corpus.vec.json")

_STOP = frozenset(
    "a an the and or of to in on at for with without is are be it its this that "
    "you your yours i we they he she as by from into over under out up down so if "
    "do does did can could would should may might will shall not no nor but than "
    "then too very just about which who whom what when where why how my me our us "
    "have has had was were been being also more most some any each".split())

_WORD = re.compile(r"[a-z0-9]+")


def _tok(text: str) -> list[str]:
    return [w for w in _WORD.findall((text or "").lower()) if w not in _STOP and len(w) > 1]


# ------------------------------------------------------------- data loading
def _read_data(*parts: str) -> str | None:
    """Read a packaged data file, e.g. _read_data('rag', 'corpus.jsonl')."""
    if _res is not None:
        try:
            ref = _res.files("cyberdistro_sc.data")
            for p in parts:
                ref = ref.joinpath(p)
            return ref.read_text(encoding="utf-8")
        except Exception:
            pass
    # filesystem fallback (dev tree / installed layout)
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    fp = os.path.join(here, "data", *parts)
    try:
        with open(fp, encoding="utf-8") as fh:
            return fh.read()
    except OSError:
        return None


@lru_cache(maxsize=1)
def corpus() -> list[dict]:
    raw = _read_data("rag", "corpus.jsonl") or ""
    out = []
    for line in raw.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            out.append(json.loads(line))
        except ValueError:
            continue
    return out


@lru_cache(maxsize=1)
def _corpus_hash() -> str:
    raw = _read_data("rag", "corpus.jsonl") or ""
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


@lru_cache(maxsize=8)
def table(name: str) -> dict:
    raw = _read_data("tables", f"{name}.json")
    if not raw:
        return {}
    try:
        return json.loads(raw)
    except ValueError:
        return {}


# ------------------------------------------------------------- lexical BM25
@lru_cache(maxsize=1)
def _index():
    docs = corpus()
    postings = []        # per-doc {term: weighted tf}
    df: dict[str, int] = {}
    lengths = []
    for d in docs:
        # title and tags count extra — they are curated retrieval hints
        toks = _tok(d.get("text", "")) + _tok(d.get("title", "")) * 3 + _tok(d.get("tags", "")) * 3
        tf: dict[str, int] = {}
        for t in toks:
            tf[t] = tf.get(t, 0) + 1
        postings.append(tf)
        lengths.append(max(1, len(toks)))
        for t in tf:
            df[t] = df.get(t, 0) + 1
    n = max(1, len(docs))
    avgdl = sum(lengths) / n
    idf = {t: math.log(1 + (n - c + 0.5) / (c + 0.5)) for t, c in df.items()}
    return postings, lengths, idf, avgdl


def bm25_scores(query: str, k1: float = 1.5, b: float = 0.75) -> list[float]:
    postings, lengths, idf, avgdl = _index()
    qterms = _tok(query)
    scores = [0.0] * len(postings)
    for i, tf in enumerate(postings):
        dl = lengths[i]
        s = 0.0
        for t in qterms:
            f = tf.get(t)
            if not f:
                continue
            s += idf.get(t, 0.0) * (f * (k1 + 1)) / (f + k1 * (1 - b + b * dl / avgdl))
        scores[i] = s
    return scores


# ----------------------------------------------------------- semantic (opt)
@lru_cache(maxsize=1)
def _vectors():
    """Load build-time corpus vectors if present AND matching the shipped
    corpus. Returns (ids, normalized vectors) or None."""
    try:
        with open(VEC_PATH, encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, ValueError):
        return None
    if data.get("hash") != _corpus_hash():
        return None            # vectors were built for a different corpus
    ids = data.get("ids") or []
    vecs = data.get("vectors") or []
    if not ids or len(ids) != len(vecs):
        return None
    norm = []
    for v in vecs:
        n = math.sqrt(sum(x * x for x in v)) or 1.0
        norm.append([x / n for x in v])
    return ids, norm


def semantic_scores(query: str, embedder) -> dict[str, float] | None:
    """Cosine similarity per corpus id, or None if unavailable."""
    vz = _vectors()
    if not vz or embedder is None:
        return None
    try:
        q = embedder(query)
    except Exception:
        q = None
    if not q:
        return None
    n = math.sqrt(sum(x * x for x in q)) or 1.0
    q = [x / n for x in q]
    ids, norm = vz
    if len(q) != len(norm[0]):
        return None
    return {cid: sum(a * b for a, b in zip(q, vec)) for cid, vec in zip(ids, norm)}


# -------------------------------------------------------------- retrieval
def retrieve(query: str, k: int = 3, embedder=None, min_score: float = 0.0) -> list[dict]:
    """Top-k corpus chunks for the query. Merges lexical + semantic when both
    are available; always returns lexical results otherwise."""
    docs = corpus()
    if not docs or not (query or "").strip():
        return []
    lex = bm25_scores(query)
    mx = max(lex) or 1.0
    lex_n = [s / mx for s in lex]                         # normalize to 0..1
    sem = semantic_scores(query, embedder)               # dict id->cos, or None
    scored = []
    for i, d in enumerate(docs):
        s = lex_n[i]
        if sem is not None:
            s = 0.5 * s + 0.5 * max(0.0, sem.get(d["id"], 0.0))
        scored.append((s, i, d))
    scored.sort(key=lambda t: t[0], reverse=True)
    out = []
    for s, _i, d in scored[:k]:
        if s <= min_score:
            continue
        out.append({**d, "score": round(s, 4)})
    return out


# ------------------------------------------------------- deterministic facts
_PORT_RE = re.compile(r"\b(\d{1,5})\b")
_ATTACK_RE = re.compile(r"\b(TA?\d{4})\b", re.IGNORECASE)


def lookup_tables(query: str) -> list[str]:
    """Exact, authoritative facts pulled from the query (no model, no guessing)."""
    q = query or ""
    ql = q.lower()
    facts: list[str] = []

    ports = table("ports")
    for m in _PORT_RE.findall(q):
        if m in ports:
            facts.append(f"Port {m} — {ports[m]}.")

    attack = table("attack")
    for m in _ATTACK_RE.findall(q):
        key = m.upper()
        if key in attack:
            facts.append(f"MITRE ATT&CK {key}: {attack[key]}")

    gloss = table("glossary")
    for term, definition in gloss.items():
        # whole-word / phrase match
        if re.search(r"(?<![a-z])" + re.escape(term) + r"(?![a-z])", ql):
            facts.append(f"{term.upper() if len(term) <= 4 else term.capitalize()}: {definition}")

    # de-duplicate, cap
    seen, out = set(), []
    for f in facts:
        if f not in seen:
            seen.add(f)
            out.append(f)
        if len(out) >= 6:
            break
    return out


# --------------------------------------------------------------- grounding
def ground(query: str, context: str = "", k: int = 3, embedder=None) -> dict:
    """Assemble grounding material for the assistant: deterministic facts,
    retrieved corpus chunks, and the live system context."""
    return {
        "facts": lookup_tables(query),
        "chunks": retrieve(query, k=k, embedder=embedder),
        "context": (context or "").strip(),
    }


def reference_text(g: dict) -> str:
    """Render grounding as a compact reference block for a model prompt."""
    parts = []
    if g.get("facts"):
        parts.append("Facts:\n" + "\n".join(f"- {f}" for f in g["facts"]))
    if g.get("chunks"):
        parts.append("Reference notes:\n" + "\n".join(
            f"- {c['title']}: {c['text']}" for c in g["chunks"]))
    if g.get("context"):
        parts.append("Live context (what the user is observing now):\n" + g["context"])
    return "\n\n".join(parts)
