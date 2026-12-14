from forkgap.signature import MISSING, PARTIAL, PATCHED, UNKNOWN, VULNERABLE, combine, parse_patch

DIFF = """diff --git a/lib/store.js b/lib/store.js
index 1..2 100644
--- a/lib/store.js
+++ b/lib/store.js
@@ -1,9 +1,9 @@
 class Store {
   constructor() {
-    this.idx = {};
+    this.idx = Object.create(null);
   }
   put(c) {
     if (!this.idx[c.domain]) {
-      this.idx[c.domain] = {};
+      this.idx[c.domain] = Object.create(null);
     }
   }
diff --git a/test/store_test.js b/test/store_test.js
--- a/test/store_test.js
+++ b/test/store_test.js
@@ -0,0 +1,2 @@
+assert.equal(polluted, undefined);
"""


def test_parse_skips_tests_and_trivia():
    sigs = parse_patch(DIFF)
    assert [s.path for s in sigs] == ["lib/store.js"]
    s = sigs[0]
    assert s.removed == ["this.idx = {};", "this.idx[c.domain] = {};"]
    assert s.added == ["this.idx = Object.create(null);", "this.idx[c.domain] = Object.create(null);"]
    assert "constructor() {" in s.context
    assert len(parse_patch(DIFF, include_tests=True)) == 2


def test_assess():
    s = parse_patch(DIFF)[0]
    vuln = "class Store {\n constructor() {\n this.idx = {};\n }\n put(c) {\n if (!this.idx[c.domain]) {\n this.idx[c.domain] = {};\n"
    fixed = vuln.replace("= {};", "= Object.create(null);")
    half = vuln.replace("this.idx = {};", "this.idx = Object.create(null);")
    assert s.assess(vuln).verdict == VULNERABLE
    assert s.assess(fixed).verdict == PATCHED
    assert s.assess(half).verdict == PARTIAL
    assert s.assess("totally different file\nnothing here\n").verdict == UNKNOWN
    assert s.assess(None).verdict == MISSING


def test_pure_addition_fix():
    diff = """diff --git a/a.c b/a.c
--- a/a.c
+++ b/a.c
@@ -1,4 +1,5 @@
 size_t n = len;
+if (n >= sizeof(buf)) return -1;
 memcpy(buf, src, n);
 buf[n] = 0;
"""
    s = parse_patch(diff)[0]
    assert s.removed == []
    assert s.assess("size_t n = len;\nmemcpy(buf, src, n);\nbuf[n] = 0;\n").verdict == VULNERABLE
    assert s.assess("size_t n = len;\nif (n >= sizeof(buf)) return -1;\nmemcpy(buf, src, n);\n").verdict == PATCHED


def test_combine():
    from forkgap.signature import FileVerdict as F

    assert combine([F("a", PATCHED, 1, 0, 1), F("b", MISSING, 0, 0, 0)]) == PATCHED
    assert combine([F("a", VULNERABLE, 0, 1, 1)]) == VULNERABLE
    assert combine([F("a", VULNERABLE, 0, 1, 1), F("b", PATCHED, 1, 0, 1)]) == PARTIAL
    assert combine([F("a", MISSING, 0, 0, 0)]) == MISSING
