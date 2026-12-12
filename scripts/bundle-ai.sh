#!/usr/bin/env bash
# bundle-ai.sh — stage a local LLM (llama.cpp runtime + a small GGUF model) into
# a live-build chroot include tree, so the edition ships a fully conversational,
# 100%-local AI assistant out of the box (no cloud, no account).
#
# The runtime/model land at /opt/cyberdistro/{llama,models} — exactly where
# cyberdistro_sc.tools.localmodel looks — so the Security Center assistant starts
# the model on demand with a RAM safety gate.
#
#   scripts/bundle-ai.sh <INCLUDES_CHROOT_DIR> [CACHE_DIR]
#
# Honest by design: the model is pinned to a repository revision AND a content
# SHA-256, and the script FAILS CLOSED if the checksum is missing or does not
# match — it never ships an unverified blob. Override the pinned inputs with the
# CYBERDISTRO_AI_* / CYBERDISTRO_LLAMA_COMMIT environment variables.
#
# Default model: Qwen3-0.6B (Apache-2.0), Q3_K_S GGUF (~308 MiB) — the newest
# small dense Qwen (same Qwen3.x family as the Sentinel edition's model) that
# still leaves ~40 MiB of headroom under GitHub's 2 GiB per-asset release limit,
# measured against the 1.70 GiB PC base image. The llama runtime is built as a
# single portable (non-native) backend to stay small. Verify the final ISO size
# at build time (build/build.sh enforces the 2 GiB limit). Requires a build host
# with: git, cmake, a C/C++ toolchain, wget and ~2 GB RAM.
#
# Fallbacks if space is tight / generous (set CYBERDISTRO_AI_MODEL_FILE + _SHA256):
#   Qwen3-0.6B-Q2_K.gguf   282.5 MiB  26d035ea15c4a2853e8d20ffc56a76f6164e17dbb6c9e532c5766700c404519d
#   Qwen3-0.6B-Q3_K_M.gguf 331.0 MiB  30bb9f9222cf58c076277879881a24e7127a10be32076d76d8c70f8defc01f5d  (very tight)
set -euo pipefail

INC="${1:-}"
[ -n "$INC" ] || { echo "usage: $0 <includes.chroot dir> [cache dir]" >&2; exit 2; }
CACHE="${2:-${CYBERDISTRO_AI_CACHE:-$(cd "$(dirname "$0")/.." && pwd)/.cache/ai}}"
mkdir -p "$CACHE"

log(){ printf '\033[1;35m[bundle-ai]\033[0m %s\n' "$*"; }
die(){ printf '\033[1;31m[bundle-ai:ERROR]\033[0m %s\n' "$*" >&2; exit 1; }

# Pinned inputs (overridable). Defaults verified against Hugging Face.
# llama.cpp pinned to b6000 (commit 4762ad7): supports the Qwen3 architecture and
# still ships the pre-built server web UI committed in-tree, so `llama-server`
# builds with just a C/C++ toolchain — no Node/npm (newer commits require an
# npm-built SvelteKit UI). Verified to build and serve the Qwen3-0.6B model.
LLAMA_COMMIT="${CYBERDISTRO_LLAMA_COMMIT:-4762ad7316dcdec20016ab5985fb46a27902204d}"
MODEL_REPO="${CYBERDISTRO_AI_MODEL_REPO:-unsloth/Qwen3-0.6B-GGUF}"
MODEL_REV="${CYBERDISTRO_AI_MODEL_REV:-50968a4468ef4233ed78cd7c3de230dd1d61a56b}"
MODEL_FILE="${CYBERDISTRO_AI_MODEL_FILE:-Qwen3-0.6B-Q3_K_S.gguf}"
MODEL_SHA256="${CYBERDISTRO_AI_MODEL_SHA256:-1d61e10a443e3e335a979eecde30bab6c2489a1e876632e22e0695178d368b67}"
MODEL_LICENSE="${CYBERDISTRO_AI_MODEL_LICENSE:-Apache-2.0}"

# RAG mini-embedder (English): bge-small-en-v1.5 Q4_K_M (~24 MiB). Used to
# pre-compute corpus vectors at build time and to embed queries at runtime, so
# the assistant can retrieve relevant notes semantically. Optional: if anything
# fails the assistant falls back to lexical retrieval, so this never aborts the
# build — but the model download is still checksum-verified (fail closed).
EMBED_REPO="${CYBERDISTRO_AI_EMBED_REPO:-CompendiumLabs/bge-small-en-v1.5-gguf}"
EMBED_REV="${CYBERDISTRO_AI_EMBED_REV:-d32f8c040ea3b516330eeb75b72bcc2d3a780ab7}"
EMBED_FILE="${CYBERDISTRO_AI_EMBED_FILE:-bge-small-en-v1.5-q4_k_m.gguf}"
EMBED_SHA256="${CYBERDISTRO_AI_EMBED_SHA256:-363a0a4855dff6c653e06efe3209157debcf7f74e52d0d7c71e2747cd523043e}"
# Corpus to embed (shipped in the Security Center package).
CORPUS="${CYBERDISTRO_RAG_CORPUS:-$(cd "$(dirname "$0")/.." && pwd)/security-center/src/cyberdistro_sc/data/rag/corpus.jsonl}"

[ -n "$MODEL_SHA256" ] || die "no model SHA-256 pinned (set CYBERDISTRO_AI_MODEL_SHA256); refusing to ship an unverified model."
for t in git cmake wget sha256sum python3; do command -v "$t" >/dev/null || die "missing build tool: $t"; done

# 1) llama.cpp (CPU-only, portable across x86-64 variants, shared libs w/ $ORIGIN rpath)
LL="$CACHE/llama-$LLAMA_COMMIT"
if [ ! -x "$LL/out/llama-server" ]; then
    log "building llama.cpp $LLAMA_COMMIT (CPU only, portable)"
    rm -rf "$LL"
    git init -q "$LL/src"
    git -C "$LL/src" fetch -q --depth 1 https://github.com/ggml-org/llama.cpp "$LLAMA_COMMIT"
    git -C "$LL/src" checkout -q FETCH_HEAD
    # Single portable backend (baseline x86-64, GGML_NATIVE=OFF): runs on any
    # x86-64 CPU and keeps the runtime small (~10 MiB) — important for the PC
    # Edition's tight size budget. The model is tiny, so baseline SIMD is ample.
    # EXAMPLES=ON is needed for the llama-embedding tool (RAG). We still build
    # only the two targets we need, so this stays fast.
    cmake -S "$LL/src" -B "$LL/build" -DCMAKE_BUILD_TYPE=Release \
        -DGGML_NATIVE=OFF \
        -DLLAMA_CURL=OFF -DLLAMA_BUILD_TESTS=OFF -DLLAMA_BUILD_EXAMPLES=ON \
        -DBUILD_SHARED_LIBS=ON -DCMAKE_BUILD_RPATH='$ORIGIN' -DCMAKE_INSTALL_RPATH='$ORIGIN' >/dev/null
    cmake --build "$LL/build" -j"$(nproc)" --target llama-server llama-embedding >/dev/null
    mkdir -p "$LL/out"
    cp -a "$LL/build/bin/llama-server" "$LL/build/bin/llama-embedding" \
          "$LL"/build/bin/*.so* "$LL/out/"
    strip --strip-unneeded "$LL"/out/* 2>/dev/null || true
fi
rm -rf "$INC/opt/cyberdistro/llama"
mkdir -p "$INC/opt/cyberdistro/llama"
cp -a "$LL"/out/* "$INC/opt/cyberdistro/llama/"
echo "$LLAMA_COMMIT" > "$INC/opt/cyberdistro/llama/LLAMA-CPP-COMMIT"

# 2) model (pinned revision + verified content hash; fail closed on mismatch)
M="$CACHE/$MODEL_FILE"
if [ ! -f "$M" ] || ! echo "$MODEL_SHA256  $M" | sha256sum -c --status; then
    log "downloading $MODEL_FILE ($MODEL_REPO@$MODEL_REV)"
    wget -q -O "$M" "https://huggingface.co/$MODEL_REPO/resolve/$MODEL_REV/$MODEL_FILE" \
        || die "model download failed"
fi
echo "$MODEL_SHA256  $M" | sha256sum -c - >/dev/null || die "model checksum mismatch — refusing to bundle."
mkdir -p "$INC/opt/cyberdistro/models"
ln -f "$M" "$INC/opt/cyberdistro/models/$MODEL_FILE" 2>/dev/null \
    || cp -f "$M" "$INC/opt/cyberdistro/models/$MODEL_FILE"
echo "$MODEL_SHA256  /opt/cyberdistro/models/$MODEL_FILE" > "$INC/opt/cyberdistro/models/SHA256SUMS"
cat > "$INC/opt/cyberdistro/models/MODEL-INFO" <<EOF
model: $MODEL_FILE
source: https://huggingface.co/$MODEL_REPO (revision $MODEL_REV)
license: $MODEL_LICENSE
sha256: $MODEL_SHA256
note: local-only; served on 127.0.0.1 on demand by the Security Center assistant.
EOF

# 3) RAG mini-embedder + pre-computed corpus vectors (optional, lexical is the
#    fallback). The embedder blob is checksum-verified; the vector pre-compute
#    is best-effort and never aborts the build.
stage_embedder() {
    [ -n "$EMBED_SHA256" ] || { log "no embedder SHA-256 pinned — skipping RAG embedder"; return 0; }
    [ -f "$CORPUS" ] || { log "RAG corpus not found at $CORPUS — skipping embedder"; return 0; }
    local E="$CACHE/$EMBED_FILE"
    if [ ! -f "$E" ] || ! echo "$EMBED_SHA256  $E" | sha256sum -c --status; then
        log "downloading embedder $EMBED_FILE ($EMBED_REPO@$EMBED_REV)"
        wget -q -O "$E" "https://huggingface.co/$EMBED_REPO/resolve/$EMBED_REV/$EMBED_FILE" \
            || { log "W: embedder download failed — RAG will use lexical retrieval"; return 0; }
    fi
    echo "$EMBED_SHA256  $E" | sha256sum -c - >/dev/null \
        || die "embedder checksum mismatch — refusing to bundle."

    # Pre-compute normalized corpus vectors with the just-built llama-embedding.
    log "pre-computing corpus vectors"
    local VEC="$INC/opt/cyberdistro/rag/corpus.vec.json"
    mkdir -p "$INC/opt/cyberdistro/rag"
    if LLAMA_EMBED_BIN="$INC/opt/cyberdistro/llama/llama-embedding" \
       EMBED_MODEL="$E" CORPUS="$CORPUS" OUT="$VEC" \
       python3 "$(dirname "$0")/rag_precompute.py"; then
        mkdir -p "$INC/opt/cyberdistro/models"
        ln -f "$E" "$INC/opt/cyberdistro/models/$EMBED_FILE" 2>/dev/null \
            || cp -f "$E" "$INC/opt/cyberdistro/models/$EMBED_FILE"
        echo "$EMBED_SHA256  /opt/cyberdistro/models/$EMBED_FILE" \
            >> "$INC/opt/cyberdistro/models/SHA256SUMS"
        log "RAG embedder + vectors staged"
    else
        log "W: vector pre-compute failed — removing embedder, RAG will use lexical retrieval"
        rm -rf "$INC/opt/cyberdistro/rag"
    fi
}
stage_embedder

SZ_MODEL=$(stat -c%s "$INC/opt/cyberdistro/models/$MODEL_FILE" 2>/dev/null || echo 0)
SZ_LLAMA=$(du -sb "$INC/opt/cyberdistro/llama" 2>/dev/null | cut -f1 || echo 0)
SZ_RAG=$(du -sb "$INC/opt/cyberdistro/rag" "$INC/opt/cyberdistro/models/$EMBED_FILE" 2>/dev/null | awk '{s+=$1} END{print s+0}')
log "staged AI: model $((SZ_MODEL/1024/1024)) MiB + runtime $((SZ_LLAMA/1024/1024)) MiB + RAG $((SZ_RAG/1024/1024)) MiB → $INC/opt/cyberdistro"
log "OK (remember: the ISO must stay < 2 GiB for a GitHub release asset)"
