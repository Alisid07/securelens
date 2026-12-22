import pytest

from securelens.scanner import Scanner


@pytest.fixture
def scanner():
    return Scanner()


def findings(scanner, code):
    return scanner.scan_code(code, filename="sample.py", use_llm=False).vulnerabilities


@pytest.mark.parametrize(
    ("code", "rule_id"),
    [
        (
            "def run(request):\n"
            "    query = 'SELECT * FROM users WHERE name = ' + request.args['name']\n"
            "    cursor.execute(query)\n",
            "PY002",
        ),
        (
            "def run(request):\n"
            "    command = request.args['command']\n"
            "    subprocess.run(command, shell=True)\n",
            "PY003",
        ),
        (
            "def run(request):\n"
            "    filename = request.args['file']\n"
            "    open(filename).read()\n",
            "PY011",
        ),
        (
            "def run(request):\n"
            "    url = request.args['url']\n"
            "    requests.get(url)\n",
            "PY012",
        ),
        (
            "def run(request):\n"
            "    payload = request.data\n"
            "    pickle.loads(payload)\n",
            "PY004",
        ),
        ('password = "hardcoded-secret-value"\n', "PY001"),
    ],
)
def test_detects_contextual_python_vulnerabilities(scanner, code, rule_id):
    matches = [finding for finding in findings(scanner, code) if finding.rule_id == rule_id]
    assert len(matches) == 1
    assert matches[0].line > 0
    assert 0 <= matches[0].confidence <= 1


@pytest.mark.parametrize(
    "code",
    [
        "cursor.execute('SELECT * FROM users WHERE id = %s', (user_id,))",
        "subprocess.run(['echo', user_input], check=True)",
        "open('/var/data/report.txt').read()",
        "requests.get('https://example.com/health')",
        "json.loads(payload)",
        "password = os.environ['APP_PASSWORD']",
        "# requests.get(request.args['url'])",
        "message = \"pickle.loads(request.data); eval(user_input)\"",
    ],
)
def test_safe_or_non_code_examples_do_not_create_contextual_findings(scanner, code):
    assert findings(scanner, code) == []


def test_finding_deduplication_keeps_stable_id_and_ast_confidence(scanner):
    code = (
        "def run(name):\n"
        '    cursor.execute(f"SELECT * FROM users WHERE name = {name}")\n'
    )
    first = findings(scanner, code)
    second = findings(scanner, code)

    matches = [finding for finding in first if finding.rule_id == "PY002"]
    assert len(matches) == 1
    assert matches[0].finding_id == next(
        finding.finding_id for finding in second if finding.rule_id == "PY002"
    )
    assert matches[0].confidence == 0.95


def test_ast_parse_failure_preserves_existing_regex_scanning(scanner):
    result = scanner.scan_code('result = eval(expr) + "unterminated', use_llm=False)
    assert any(finding.rule_id == "PY005" for finding in result.vulnerabilities)
