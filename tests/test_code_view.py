"""Rules match code, not text that only mentions code.

These cases are deliberately different from the benchmark corpus, so they
check that comment/string masking generalises instead of fitting the corpus.
"""

import pytest

from securelens.scanner import Scanner, _code_view


def rules(code: str) -> list[tuple[str, int]]:
    result = Scanner().scan_code(code, use_llm=False)
    return sorted((v.rule_id, v.line) for v in result.vulnerabilities)


# ── text that only mentions a risky call ──────────────────────


@pytest.mark.parametrize(
    "code",
    [
        "x = parse(data)  # never call eval(data) here",
        '"""Do not use pickle.loads(blob) on untrusted input."""',
        "def f():\n    '''\n    Example: os.system(cmd)\n    '''\n    return 1",
        "warning = 'requests.get(url, verify=False) disables TLS checks'",
        "help_text = \"set debug=True only locally\"",
        "example = 'token = \"abcd1234\"'",
        "log.info('hashlib.md5(data) is weak')",
    ],
)
def test_mentions_in_comments_and_strings_are_not_findings(code):
    assert rules(code) == []


def test_code_before_a_comment_is_still_scanned():
    assert rules("result = eval(expr)  # TODO: replace eval") == [("PY005", 1)]


def test_line_numbers_survive_multiline_strings():
    code = 'doc = """\nline one\nline two\n"""\nresult = eval(expr)\n'
    assert rules(code) == [("PY005", 5)]


def test_secret_assignment_still_detected_after_masking():
    assert rules('api_key = "sk-live-0123456789"') == [("PY001", 1)]


# ── SQL rule: placeholders are safe, string building is not ───


@pytest.mark.parametrize(
    "code",
    [
        'cur.execute("SELECT * FROM t WHERE id = %s", (uid,))',
        'cur.execute("SELECT * FROM t WHERE id = ?", [uid])',
        'cur.executemany("INSERT INTO t VALUES (%s, %s)", rows)',
    ],
)
def test_parameterised_queries_are_not_findings(code):
    assert rules(code) == []


@pytest.mark.parametrize(
    "code",
    [
        'cur.execute("SELECT * FROM t WHERE id = %s" % uid)',
        'cur.execute("SELECT * FROM t WHERE name = \'" + name + "\'")',
        'cur.execute(f"SELECT * FROM t WHERE name = {name}")',
        'cur.execute("SELECT * FROM t WHERE id = {}".format(uid))',
        'cur.executemany("DELETE FROM t WHERE id = %d" % uid, [])',
    ],
)
def test_queries_built_from_strings_are_findings(code):
    assert rules(code) == [("PY002", 1)]


# ── the masking helper itself ─────────────────────────────────


def test_code_view_preserves_positions():
    code = 'a = "secret text"  # note\nb = 2\n'
    view = _code_view(code)
    assert len(view) == len(code)
    assert view.splitlines()[1] == "b = 2"
    assert "secret" not in view and "note" not in view


def test_untokenizable_snippet_falls_back_to_raw_text():
    # An unterminated string cannot be tokenized; the scanner must still see eval().
    assert rules('result = eval(expr) + "unterminated') == [("PY005", 1)]
