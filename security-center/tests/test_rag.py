"""Unit tests for grounded retrieval (RAG): lexical, tables, semantic merge."""

import json
import os
import tempfile
import unittest

from cyberdistro_sc.tools import rag


class TestLexical(unittest.TestCase):
    def test_corpus_loads(self):
        self.assertGreater(len(rag.corpus()), 10)

    def test_retrieve_forensics(self):
        r = rag.retrieve("how do I recover deleted files from a disk?", k=2)
        self.assertTrue(r)
        self.assertEqual(r[0]["id"], "forensics")

    def test_retrieve_bridge(self):
        r = rag.retrieve("what does the transparent bridge show me?", k=1)
        self.assertEqual(r[0]["id"], "monitor")

    def test_retrieve_empty_query(self):
        self.assertEqual(rag.retrieve("", k=3), [])


class TestTables(unittest.TestCase):
    def test_port_lookup(self):
        facts = rag.lookup_tables("what is port 3389 used for?")
        self.assertTrue(any("3389" in f and "RDP" in f for f in facts))

    def test_attack_lookup(self):
        facts = rag.lookup_tables("explain TA0011")
        self.assertTrue(any("Command and Control" in f for f in facts))

    def test_glossary_lookup(self):
        facts = rag.lookup_tables("what is a mac address?")
        self.assertTrue(any("hardware address" in f.lower() for f in facts))

    def test_no_false_port(self):
        # a number that is not a known port yields no port fact
        self.assertFalse(any(f.startswith("Port 49231") for f in rag.lookup_tables("device 49231")))


class TestGrounding(unittest.TestCase):
    def test_ground_and_reference(self):
        g = rag.ground("why can't I read https contents?", context="10.0.0.5 -> site.example")
        self.assertIn("chunks", g)
        ref = rag.reference_text(g)
        self.assertIn("Reference notes", ref)
        self.assertIn("site.example", ref)


class TestSemantic(unittest.TestCase):
    def test_semantic_merge_with_injected_vectors(self):
        docs = rag.corpus()
        dims = 4
        # give the 'tor' chunk a vector aligned with the query embedding
        vectors, ids = [], []
        for d in docs:
            ids.append(d["id"])
            vectors.append([1.0, 0.0, 0.0, 0.0] if d["id"] == "tor" else [0.0, 1.0, 0.0, 0.0])
        meta = {"hash": rag._corpus_hash(), "dims": dims, "ids": ids, "vectors": vectors}
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            json.dump(meta, f)
            path = f.name
        old = rag.VEC_PATH
        try:
            rag.VEC_PATH = path
            rag._vectors.cache_clear()
            # a query that lexically matches nothing much, but the embedder maps
            # it onto the 'tor' vector → semantic pulls 'tor' to the top
            r = rag.retrieve("xyzzy", k=1, embedder=lambda t: [1.0, 0.0, 0.0, 0.0])
            self.assertEqual(r[0]["id"], "tor")
        finally:
            rag.VEC_PATH = old
            rag._vectors.cache_clear()
            os.unlink(path)

    def test_vectors_ignored_on_hash_mismatch(self):
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as f:
            json.dump({"hash": "deadbeef", "ids": ["x"], "vectors": [[1.0]]}, f)
            path = f.name
        old = rag.VEC_PATH
        try:
            rag.VEC_PATH = path
            rag._vectors.cache_clear()
            self.assertIsNone(rag._vectors())
        finally:
            rag.VEC_PATH = old
            rag._vectors.cache_clear()
            os.unlink(path)


if __name__ == "__main__":
    unittest.main()
