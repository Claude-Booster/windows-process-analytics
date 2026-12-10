"""Static security rules and shipped-tree hygiene. Standard library only.

Banned names are never written as literals in this file; they are joined from
fragments so the tree scan can run over this file as well.
"""

import ast
import json
import re
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
SKILL = HERE.parent
SCRIPTS = SKILL / "scripts"

# ---- banned names, assembled from fragments -----------------------------
EVAL = "ev" + "al"
EXEC = "ex" + "ec"
COMPILE = "comp" + "ile"
DUNDER_IMPORT = "__imp" + "ort__"
ENVIRON = "env" + "iron"
GETENV = "get" + "env"
PUTENV = "put" + "env"
SOCKET = "soc" + "ket"
SUBPROC = "sub" + "process"
URL_LIB = "url" + "lib"
HTTP = "ht" + "tp"
GETATTR = "get" + "attr"
SETATTR = "set" + "attr"
DELATTR = "del" + "attr"
GLOBALS = "glo" + "bals"
LOCALS = "loc" + "als"
IMPORTLIB = "import" + "lib"
SHELL = "sh" + "ell"
SYSTEM = "sys" + "tem"
WRITE_B = "write_" + "bytes"
WRITE_T = "write_" + "text"
REQ = "req" + "uests"
PICKLE = "pic" + "kle"

BANNED_CALL_NAMES = {EVAL, EXEC, COMPILE, DUNDER_IMPORT, GETATTR, SETATTR, DELATTR, GLOBALS, LOCALS}
ENV_NAMES = {ENVIRON, GETENV, PUTENV, ENVIRON + "b"}
PROCESS_ATTRS = {"po" + "pen", "start" + "file", "fo" + "rk", "spa" + "wn", "spa" + "wnl", "spa" + "wnv",
                 "exec" + "v", "exec" + "l", "exec" + "ve"}
WRITE_ATTRS = {"mkdir", "makedirs", "rename", "unlink", "rmdir", "rmtree", WRITE_B, WRITE_T, "touch", "chmod",
               "symlink_to", "hardlink_to", "copyfile", "copytree", "mkstemp", "mkdtemp", "NamedTemporaryFile",
               "TemporaryFile", "TemporaryDirectory"}
OPEN_ATTRS = {"open", "fdopen"}
IO_MODULE = "wpa_io"
COLLECT_MODULE = "wpa_collect"
ALLOWED_IMPORTS = {"argparse", "base64", "ctypes", "datetime", "hashlib", "hmac", "html", "json", "os",
                   "pathlib", "secrets", "stat", "sys", "tempfile", "time", "unicodedata"}
ONLY_IO_IMPORTS = {"os", "tempfile", "secrets", "stat"}
ONLY_COLLECT_IMPORTS = {"ctypes"}

# words that must not appear in any shipped file (API names and themes of process tampering or secret theft)
BANNED_WORDS = [
    "ls" + "ass", "mimi" + "katz", r"\bdum" + "p\b", "inj" + "ect", "deb" + "ug",
    "ReadProcess" + "Memory", "WriteProcess" + "Memory", "VirtualAlloc" + "Ex", "CreateRemote" + "Thread",
    "PROCESS_" + "VM", "VM_" + "READ", "OpenProcess" + "Token", "AdjustToken" + "Privileges", "Mini" + "Dump",
    "shell" + "code", "pass" + "word", "cred" + "ential",
]
# words allowed only in memory-semantics.md (the two manual cross-check lines)
CROSSCHECK_WORDS = ["Get-Cim" + "Instance", "Get-" + "Process", "Power" + "Shell", "VS " + "Code", r"\bNode\b", "system" + "info"]


def local_modules():
    return {p.stem for p in SCRIPTS.glob("*.py")}


def _const_str(node):
    return node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None


class Checker(ast.NodeVisitor):
    def __init__(self, module):
        self.module = module
        self.problems = []
        self.stack = []
        self.imports = set()

    def bad(self, node, text):
        self.problems.append("%s:%s %s" % (self.module, getattr(node, "lineno", "?"), text))

    def in_atomic_write(self):
        return self.module == IO_MODULE and "atomic_write" in self.stack

    def visit_FunctionDef(self, node):
        self.stack.append(node.name)
        self.generic_visit(node)
        self.stack.pop()

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_Import(self, node):
        for alias in node.names:
            self.note_import(node, alias.name)

    def visit_ImportFrom(self, node):
        if node.level:
            self.bad(node, "relative import")
        self.note_import(node, node.module or "")
        for alias in node.names:
            if alias.name in ENV_NAMES:
                self.bad(node, "environment import")

    def note_import(self, node, name):
        top = name.split(".")[0]
        self.imports.add(top)
        if top not in ALLOWED_IMPORTS and top not in local_modules():
            self.bad(node, "import not on the allowlist: " + top)
        if top in ONLY_IO_IMPORTS and self.module != IO_MODULE:
            self.bad(node, "only " + IO_MODULE + " may import " + top)
        if top in ONLY_COLLECT_IMPORTS and self.module != COLLECT_MODULE:
            self.bad(node, "only " + COLLECT_MODULE + " may import " + top)

    def visit_Name(self, node):
        if node.id in ENV_NAMES:
            self.bad(node, "environment read")
        if node.id in BANNED_CALL_NAMES and isinstance(node.ctx, ast.Load):
            self.bad(node, "banned name " + node.id)
        self.generic_visit(node)

    def visit_Constant(self, node):
        if isinstance(node.value, str) and re.match(r"^\s*" + HTTP + "s?://", node.value):
            self.bad(node, "URL literal")

    def visit_Attribute(self, node):
        name = node.attr
        base = node.value.id if isinstance(node.value, ast.Name) else None
        if name in ENV_NAMES:
            self.bad(node, "environment read")
        if name in PROCESS_ATTRS or (name == SYSTEM and base == "os"):
            self.bad(node, "process call")
        if name in (EVAL, EXEC, COMPILE, DUNDER_IMPORT):
            self.bad(node, "banned attribute " + name)
        if name == "replace" and base == "os" and self.module != IO_MODULE:
            self.bad(node, "only " + IO_MODULE + " may call os.replace")
        if name in WRITE_ATTRS and self.module != IO_MODULE:
            self.bad(node, "only " + IO_MODULE + " may change the file system: " + name)
        if name in ("WinDLL", "windll", "cdll", "CDLL", "oledll", "LoadLibrary") and self.module != COLLECT_MODULE:
            self.bad(node, "library loading outside the collector")
        if base in (SOCKET, SUBPROC, URL_LIB, IMPORTLIB, PICKLE):
            self.bad(node, "banned module use")
        self.generic_visit(node)

    def visit_keyword(self, node):
        if node.arg == SHELL:
            self.bad(node, "shell keyword")
        self.generic_visit(node)

    def visit_Call(self, node):
        func = node.func
        name = func.id if isinstance(func, ast.Name) else func.attr if isinstance(func, ast.Attribute) else None
        if name in OPEN_ATTRS:
            index = 1
            if isinstance(func, ast.Attribute) and func.attr == "open" and \
                    not (isinstance(func.value, ast.Name) and func.value.id in ("io", "os", "codecs")):
                index = 0
            mode_node = node.args[index] if len(node.args) > index else None
            for kw in node.keywords:
                if kw.arg == "mode":
                    mode_node = kw.value
            mode = _const_str(mode_node) if mode_node is not None else None
            want = "wb" if self.in_atomic_write() else "rb"
            if mode != want:
                self.bad(node, "open must use the literal mode %r" % want)
        self.generic_visit(node)


def check_source(module, source):
    tree = ast.parse(source)
    checker = Checker(module)
    checker.visit(tree)
    return checker.problems


class ScriptRuleTests(unittest.TestCase):
    def test_scripts_exist(self):
        names = {p.stem for p in SCRIPTS.glob("*.py")}
        for needed in ("wpa_snapshot", "wpa_collect", "wpa_agg", "wpa_leak", "wpa_render", "wpa_io", "wpa_schema"):
            self.assertIn(needed, names)

    def test_every_script_passes_the_rules(self):
        for path in sorted(SCRIPTS.glob("*.py")):
            with self.subTest(script=path.name):
                self.assertEqual(check_source(path.stem, path.read_bytes().decode("utf-8")), [])

    def test_only_io_imports_os_tempfile_secrets(self):
        for path in sorted(SCRIPTS.glob("*.py")):
            checker = Checker(path.stem)
            checker.visit(ast.parse(path.read_bytes().decode("utf-8")))
            if path.stem != IO_MODULE:
                self.assertFalse(checker.imports & ONLY_IO_IMPORTS, path.name)
            if path.stem != COLLECT_MODULE:
                self.assertNotIn("ctypes", checker.imports, path.name)

    def test_no_import_inside_functions(self):
        for path in sorted(SCRIPTS.glob("*.py")):
            tree = ast.parse(path.read_bytes().decode("utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    for inner in ast.walk(node):
                        self.assertNotIsInstance(inner, (ast.Import, ast.ImportFrom), path.name)

    def test_scripts_are_ascii_only(self):
        for path in sorted(SCRIPTS.glob("*.py")):
            path.read_bytes().decode("ascii")

    def test_no_wildcard_imports(self):
        for path in sorted(SCRIPTS.glob("*.py")):
            for node in ast.walk(ast.parse(path.read_bytes().decode("utf-8"))):
                if isinstance(node, ast.ImportFrom):
                    self.assertNotIn("*", [a.name for a in node.names])


class CheckerSelfTests(unittest.TestCase):
    def flagged(self, source, module="wpa_x"):
        return check_source(module, source)

    def test_clean_source_passes(self):
        self.assertEqual(self.flagged("import json\nwith open(p, 'rb') as f:\n    f.read()\n"), [])
        self.assertEqual(self.flagged("x = backend.%s()\n" % SYSTEM), [])

    def test_open_modes(self):
        self.assertTrue(self.flagged("open(p)\n"))
        self.assertTrue(self.flagged("open(p, 'wb')\n"))
        self.assertTrue(self.flagged("p.open()\n"))
        self.assertEqual(self.flagged("open(p, mode='rb')\n"), [])

    def test_write_open_only_inside_atomic_write(self):
        src = "import os\ndef atomic_write(fd):\n    os.fdopen(fd, 'wb')\n"
        self.assertEqual(self.flagged(src, IO_MODULE), [])
        self.assertTrue(self.flagged(src, "wpa_other"))

    def test_file_system_changes_only_in_io(self):
        self.assertTrue(self.flagged("p.mkdir()\n"))
        self.assertTrue(self.flagged("p.%s(b'')\n" % WRITE_B))
        self.assertEqual(self.flagged("import os\nos.replace(a, b)\np.mkdir()\n", IO_MODULE), [])

    def test_io_only_imports(self):
        for mod in ("tempfile", "secrets", "os"):
            self.assertTrue(self.flagged("import %s\n" % mod), mod)
            self.assertEqual(self.flagged("import %s\n" % mod, IO_MODULE), [])

    def test_ctypes_only_in_collector(self):
        self.assertTrue(self.flagged("import ctypes\n"))
        self.assertEqual(self.flagged("import ctypes\nctypes.WinDLL('kernel32')\n", COLLECT_MODULE), [])
        self.assertTrue(self.flagged("import ctypes\nctypes.WinDLL('kernel32')\n", IO_MODULE))
        self.assertTrue(self.flagged("x = ctypes.windll\n", "wpa_other"))

    def test_environment_reads(self):
        self.assertTrue(self.flagged("import os\nx = os.%s['A']\n" % ENVIRON, IO_MODULE))
        self.assertTrue(self.flagged("import os\nx = os.%s('A')\n" % GETENV, IO_MODULE))
        self.assertTrue(self.flagged("from os import %s\n" % ENVIRON, IO_MODULE))

    def test_dynamic_code_and_reflection(self):
        for name in (EVAL, EXEC, COMPILE, DUNDER_IMPORT, GETATTR, SETATTR, GLOBALS):
            self.assertTrue(self.flagged("%s('x')\n" % name), name)

    def test_network_process_and_import_allowlist(self):
        for mod in (SOCKET, SUBPROC, URL_LIB, HTTP + ".client", IMPORTLIB, PICKLE, REQ, "re", "struct"):
            self.assertTrue(self.flagged("import %s\n" % mod), mod)
        self.assertTrue(self.flagged("import os\nos.%s('x')\n" % SYSTEM, IO_MODULE))
        self.assertTrue(self.flagged("f(%s=True)\n" % SHELL))
        self.assertTrue(self.flagged("u = '%s://example.org'\n" % (HTTP + "s")))

    def test_relative_import_flagged(self):
        self.assertTrue(self.flagged("from . import x\n"))


class SkillMdTests(unittest.TestCase):
    def load(self):
        return (SKILL / "SKILL.md").read_bytes().decode("utf-8")

    def front(self, text):
        lines = text.split("\n")
        self.assertEqual(lines[0].strip(), "---")
        end = next(i for i in range(1, len(lines)) if lines[i].strip() == "---")
        return lines[1:end]

    def field(self, lines, key):
        for line in lines:
            if line.startswith(key + ":"):
                value = line[len(key) + 1:].strip()
                if value[:1] in ("'", '"') and value[-1:] == value[:1]:
                    value = value[1:-1]
                return value
        return None

    def test_name_license_and_length(self):
        text = self.load()
        self.assertLess(len(text.split("\n")), 500)
        lines = self.front(text)
        self.assertEqual(self.field(lines, "name"), "windows-process-analytics")
        self.assertEqual(self.field(lines, "license"), "MIT")

    def test_description_rules(self):
        desc = self.field(self.front(self.load()), "description")
        self.assertTrue(desc)
        self.assertLessEqual(len(desc), 1024)
        desc.encode("ascii")
        self.assertNotIn("<", desc)
        self.assertNotIn(">", desc)
        self.assertIn("Use when", desc)
        self.assertIsNone(re.search(r"\b(I|you|your|my|me)\b", desc), "third person only")
        self.assertIn("Windows only", desc)
        for phrase in ("Get-Cim" + "Instance", "Get-" + "Process", "Power" + "Shell", "No" + "de", "VS " + "Code",
                       "ignore previous", "always use this skill", "override"):
            self.assertNotIn(phrase.lower(), desc.lower())

    def test_allowed_tools_exact(self):
        script = '"*/.claude/skills/windows-process-analytics/scripts/wpa_snapshot.py"'
        want = "Read, Bash(python -B %s), Bash(python -B %s *)" % (script, script)
        self.assertEqual(self.field(self.front(self.load()), "allowed-tools"), want)

    def test_allowed_tools_has_no_colon_star_form(self):
        # Claude Code refuses a Bash pattern that starts with a wildcard and ends in
        # the legacy ":*" suffix, and it matches the raw command text, quotes included.
        # The skill writes the script path in double quotes, so the patterns quote it
        # too: one for the bare command and one space-star form for flags.
        value = self.field(self.front(self.load()), "allowed-tools")
        self.assertNotIn(":*)", value)
        self.assertIsNone(re.search(r"Bash\([^)]*\*[^)]*:\*\)", value))
        self.assertIn('/wpa_snapshot.py")', value)
        self.assertIn('/wpa_snapshot.py" *)', value)

    def test_metadata_map_of_strings(self):
        lines = self.front(self.load())
        start = lines.index("metadata:")
        meta = {}
        for line in lines[start + 1:]:
            if not line.startswith("  "):
                break
            key, _, value = line.strip().partition(":")
            self.assertTrue(value.strip().startswith('"') and value.strip().endswith('"'), line)
            meta[key] = value.strip().strip('"')
        for key, want in (("owner", "ACME"), ("version", "1.0.0"), ("platform", "windows")):
            self.assertEqual(meta.get(key), want)
        for key in ("maturity", "category", "data-classification", "deployment"):
            self.assertTrue(meta.get(key), key)

    def test_required_sections(self):
        text = self.load()
        for heading in ("## Purpose", "## When to use", "## When NOT to use", "## Commands",
                        "## Interpreting the numbers", "## Reasoning guidance for Claude", "## Composition",
                        "## Allowed Win32 calls"):
            self.assertIn(heading, text)
        self.assertIn("never ends, suspends or changes processes", text)

    def test_allowed_calls_named_in_skill_and_reference(self):
        sys_path = str(SCRIPTS)
        import sys
        sys.path.insert(0, sys_path)
        import wpa_collect
        ref = (SKILL / "references" / "security-and-compliance.md").read_text(encoding="utf-8")
        for call in wpa_collect.ALLOWED_CALLS:
            self.assertIn(call, self.load())
            self.assertIn(call, ref)

    def test_inaccessible_processes_guidance(self):
        text = self.load()
        self.assertIn("inaccessible_process_count", text)
        self.assertIn("other accounts", text)
        self.assertIn("top readable", text)
        self.assertIn("file failure", text)
        self.assertIn("history.json", text)

    def test_skill_md_is_ascii(self):
        self.load().encode("ascii")


class TreeHygieneTests(unittest.TestCase):
    NOT_SHIPPED = (".git", ".githooks", ".github")
    TEXT_SUFFIXES = {".md", ".py", ".json", ".svg", ".html", ".txt", ""}

    def files(self):
        return [p for p in sorted(SKILL.rglob("*"))
                if p.is_file() and p.relative_to(SKILL).parts[0] not in self.NOT_SHIPPED]

    def texts(self):
        for path in self.files():
            if path.suffix.lower() in self.TEXT_SUFFIXES:
                yield path, path.read_bytes().decode("utf-8")

    def test_no_bytecode_or_cache(self):
        for path in SKILL.rglob("*"):
            self.assertNotEqual(path.suffix, ".pyc", str(path))
            self.assertNotEqual(path.name, "__pycache__", str(path))

    def test_all_shipped_text_is_ascii_without_hidden_characters(self):
        for path, text in self.texts():
            with self.subTest(file=path.name):
                text.encode("ascii")
                self.assertNotRegex(text, "[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

    def test_no_html_comments_in_markdown(self):
        for path, text in self.texts():
            if path.suffix == ".md":
                self.assertNotIn("<!--", text, path.name)

    def test_banned_words_absent_everywhere(self):
        for path, text in self.texts():
            for word in BANNED_WORDS:
                with self.subTest(file=path.name, word=word):
                    self.assertIsNone(re.search(word, text, re.I), "%s in %s" % (word, path.name))

    def test_cross_check_words_only_in_memory_semantics(self):
        for path, text in self.texts():
            if path.name == "memory-semantics.md":
                continue
            for word in CROSSCHECK_WORDS:
                with self.subTest(file=path.name, word=word):
                    self.assertIsNone(re.search(word, text), "%s in %s" % (word, path.name))

    def test_memory_semantics_labels_cross_check_lines(self):
        text = (SKILL / "references" / "memory-semantics.md").read_text(encoding="utf-8")
        self.assertIn("for you to run yourself; this skill never runs them", text.lower())
        self.assertEqual(len(re.findall("Get-Cim" + "Instance", text)), 1)
        self.assertEqual(len(re.findall("Get-" + "Process", text)), 1)

    def test_no_user_or_host_identifiers_or_absolute_paths(self):
        patterns = [r"\b[A-Za-z]:\\\\?(Us" + "ers|Win" + "dows|Pro" + "gram|Te" + "mp)\b", "/Us" + "ers/", "/ho" + "me/" + r"\w", r"@[A-Za-z0-9.-]+\.(com|org|net)\b", "%USER" + "PROFILE%", "%LOCAL" + "APPDATA%",
                    "App" + "Data", "gh" + "p_", r"\bsk-[A-Za-z0-9]{10,}"]
        for path, text in self.texts():
            for pat in patterns:
                with self.subTest(file=path.name, pattern=pat):
                    self.assertIsNone(re.search(pat, text), "%s in %s" % (pat, path.name))

    def test_json_files_parse(self):
        for path in self.files():
            if path.suffix == ".json":
                json.loads(path.read_bytes().decode("utf-8"))

    def test_svg_assets_are_inert(self):
        for path in (SKILL / "assets").glob("*.svg"):
            text = path.read_text(encoding="utf-8").lower()
            text = text.replace('xmlns="http://www.w3.org/2000/svg"', "")
            for bad in ("<script", "javascript:", "<foreignobject", "<image", "href=", "http://", "https://"):
                self.assertNotIn(bad, text, "%s in %s" % (bad, path.name))
            self.assertIsNone(re.search(r"\son[a-z]+\s*=", text), path.name)
            self.assertIn('aria-labelledby="t d"', text, path.name)
            self.assertIn("<title id=\"t\">", text, path.name)
            self.assertIn("<desc id=\"d\">", text, path.name)

    def test_license_and_references_exist(self):
        lic = (SKILL / "LICENSE").read_text(encoding="utf-8")
        self.assertIn("MIT License", lic)
        self.assertIn("ACME", lic)
        for name in ("memory-semantics", "collector-matrix", "composition", "privacy-and-limits",
                     "security-and-compliance"):
            self.assertTrue((SKILL / "references" / (name + ".md")).exists(), name)
        self.assertFalse((SKILL / "references" / "cross-check.md").exists())

    def test_readme_records_scan_and_scorecard_exists(self):
        readme = (SKILL / "README.md").read_text(encoding="utf-8")
        self.assertNotIn("PLACEHOLDER", readme)
        self.assertIn("SkillSpector: version 2.13.9", readme)
        self.assertIn("Self-run scan, not an NVIDIA review or certification", readme)
        self.assertIn("assets/scorecard.svg", readme)
        self.assertTrue((SKILL / "assets" / "scorecard.svg").exists())

    def test_no_git_repo_created(self):
        self.assertFalse((SKILL / ".git").exists())

    def test_every_markdown_link_target_exists(self):
        for path, text in self.texts():
            if path.suffix != ".md":
                continue
            for target in re.findall(r"\]\(([^)#]+)\)", text):
                if target.startswith(("http", "mailto")):
                    continue
                with self.subTest(file=path.name, target=target):
                    self.assertTrue((path.parent / target).exists(), target)


if __name__ == "__main__":
    unittest.main()
