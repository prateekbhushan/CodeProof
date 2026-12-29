import ast
import os
import sys
import tempfile
import time
from dataclasses import dataclass
from typing import List, Tuple

_REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from rich.console import Console
from rich.table import Table

from adapters.python_adapter import PythonExperimentalAdapter


@dataclass(frozen=True)
class PyBenchmarkCase:
    case_id: str
    category: str
    expect_vuln: bool
    code: str
    expected_substrings: Tuple[str, ...] = ()
    allow_skipped: bool = False


def build_python_benchmark_cases() -> List[PyBenchmarkCase]:
    """Vulnerable and safe negative control cases across CWE-95, CWE-78, CWE-502, CWE-89, CWE-22, CWE-798."""
    return [
        # --- Vulnerable Cases (16) ---
        PyBenchmarkCase(
            "cwe95_eval", "CWE-95", True,
            "def parse(raw):\n    return eval(raw)\n",
            ("import ast", "ast.literal_eval(raw)"),
        ),
        PyBenchmarkCase(
            "cwe95_exec_skip", "CWE-95", True,
            "def run_code(src):\n    exec(src)\n",
            allow_skipped=True,
        ),
        PyBenchmarkCase(
            "cwe78_subprocess_literal", "CWE-78", True,
            'import subprocess\ndef ping():\n    return subprocess.run("echo hello", shell=True)\n',
            ("['echo', 'hello']", "shell=False"),
        ),
        PyBenchmarkCase(
            "cwe78_subprocess_dynamic_skip", "CWE-78", True,
            "import subprocess\ndef run(cmd):\n    return subprocess.call(cmd, shell=True)\n",
            allow_skipped=True,
        ),
        PyBenchmarkCase(
            "cwe502_yaml_load", "CWE-502", True,
            "import yaml\ndef load_cfg(raw):\n    return yaml.load(raw)\n",
            ("yaml.safe_load(raw)",),
        ),
        PyBenchmarkCase(
            "cwe502_yaml_unsafe_load", "CWE-502", True,
            "import yaml\ndef load_cfg(raw):\n    return yaml.unsafe_load(raw)\n",
            ("yaml.safe_load(raw)",),
        ),
        PyBenchmarkCase(
            "cwe502_pickle_loads_skip", "CWE-502", True,
            "import pickle\ndef decode(blob):\n    return pickle.loads(blob)\n",
            allow_skipped=True,
        ),
        PyBenchmarkCase(
            "cwe89_fstring", "CWE-89", True,
            'def find_user(cur, name):\n    return cur.execute(f"SELECT * FROM users WHERE name = \'{name}\'")\n',
            ("SELECT * FROM users WHERE name = ?", "(name,)"),
        ),
        PyBenchmarkCase(
            "cwe89_percent", "CWE-89", True,
            'def find_by_id(cur, uid):\n    return cur.execute("SELECT id FROM users WHERE id = %s" % uid)\n',
            ("SELECT id FROM users WHERE id = ?", "(uid,)"),
        ),
        PyBenchmarkCase(
            "cwe89_format", "CWE-89", True,
            'def find_email(cur, email):\n    return cur.execute("SELECT * FROM users WHERE email = \'{}\'".format(email))\n',
            ("SELECT * FROM users WHERE email = ?", "(email,)"),
        ),
        PyBenchmarkCase(
            "cwe89_concat", "CWE-89", True,
            'def drop_item(cur, item_id):\n    return cur.execute("DELETE FROM items WHERE id = " + item_id)\n',
            ("DELETE FROM items WHERE id = ?", "(item_id,)"),
        ),
        PyBenchmarkCase(
            "cwe89_table_ident_skip", "CWE-89", True,
            'def dump_table(cur, tbl, uid):\n    return cur.execute(f"SELECT * FROM {tbl} WHERE id = {uid}")\n',
            allow_skipped=True,
        ),
        PyBenchmarkCase(
            "cwe22_open_join", "CWE-22", True,
            "import os\ndef read_doc(base_dir, fname):\n    return open(os.path.join(base_dir, fname), 'r')\n",
            ("os.path.realpath", "os.path.commonpath", "raise ValueError"),
        ),
        PyBenchmarkCase(
            "cwe22_open_bare_skip", "CWE-22", True,
            "def read_raw(user_path):\n    return open(user_path, 'r')\n",
            allow_skipped=True,
        ),
        PyBenchmarkCase(
            "cwe798_api_key", "CWE-798", True,
            'API_KEY = "sk-live-987654321"\n',
            ("import os", 'os.environ.get("API_KEY", "")'),
        ),
        PyBenchmarkCase(
            "cwe798_annassign_password", "CWE-798", True,
            'db_password: str = "Sup3rS3cret!"\n',
            ("import os", 'os.environ.get("DB_PASSWORD", "")'),
        ),
        # --- Safe Negative Controls (10) ---
        PyBenchmarkCase(
            "safe_literal_eval", "CWE-95", False,
            "import ast\ndef parse(raw):\n    return ast.literal_eval(raw)\n",
        ),
        PyBenchmarkCase(
            "safe_subprocess_list", "CWE-78", False,
            'import subprocess\ndef ping():\n    return subprocess.run(["echo", "hello"], shell=False)\n',
        ),
        PyBenchmarkCase(
            "safe_yaml_safeloader", "CWE-502", False,
            "import yaml\ndef load_cfg(raw):\n    return yaml.load(raw, Loader=yaml.SafeLoader)\n",
        ),
        PyBenchmarkCase(
            "safe_generic_load", "CWE-502", False,
            "def load_other(obj, data):\n    return obj.load(data)\n",
        ),
        PyBenchmarkCase(
            "safe_sql_parameterized", "CWE-89", False,
            'def find_user(cur, name):\n    return cur.execute("SELECT * FROM users WHERE name = ?", (name,))\n',
        ),
        PyBenchmarkCase(
            "safe_open_literal", "CWE-22", False,
            'def read_cfg():\n    return open("config.json", "r")\n',
        ),
        PyBenchmarkCase(
            "safe_open_guarded", "CWE-22", False,
            (
                "import os\n"
                "def read_doc(base_dir, fname):\n"
                "    base = os.path.realpath(base_dir)\n"
                "    target = os.path.realpath(os.path.join(base_dir, fname))\n"
                "    if os.path.commonpath([base, target]) != base:\n"
                '        raise ValueError("escape")\n'
                '    return open(target, "r")\n'
            ),
        ),
        PyBenchmarkCase(
            "safe_secret_env", "CWE-798", False,
            'import os\nAPI_KEY = os.environ.get("API_KEY", "")\n',
        ),
        PyBenchmarkCase(
            "safe_secret_placeholder_empty", "CWE-798", False,
            'PASSWORD = ""\nAPI_KEY = "YOUR_API_KEY"\ntoken: str\n',
        ),
        PyBenchmarkCase(
            "safe_secret_url_field", "CWE-798", False,
            'token_url = "https://auth.example.com/token"\npassword_field = "pwd"\n',
        ),
    ]


def run_python_benchmark() -> int:
    adapter = PythonExperimentalAdapter()
    cases = build_python_benchmark_cases()
    tp = tn = fp = fn = 0
    repaired = skipped = syntax_errors = 0
    latencies_ms: List[float] = []
    failures: List[str] = []

    with tempfile.TemporaryDirectory(prefix="codeproof_py_bench_") as tmpdir:
        for case in cases:
            src_path = os.path.join(tmpdir, f"{case.case_id}.py")
            diff_path = os.path.join(tmpdir, f"{case.case_id}.diff")
            with open(src_path, "w", encoding="utf-8") as fh:
                fh.write(case.code)

            t0 = time.perf_counter()
            res = adapter.run(file_path=src_path, output_path=diff_path, skip_dynamic=True)
            latencies_ms.append((time.perf_counter() - t0) * 1000.0)

            detected = int(res.get("total_detected", 0))
            ver = int(res.get("verified_count", 0))
            skip = int(res.get("skipped_count", 0))
            patched = res.get("patched_code") or case.code

            try:
                ast.parse(patched)
            except SyntaxError as exc:
                syntax_errors += 1
                failures.append(f"{case.case_id}: AST SyntaxError: {exc}")

            if case.expect_vuln:
                if detected >= 1:
                    if case.allow_skipped and skip >= 1:
                        tp += 1
                        skipped += 1
                    elif ver >= 1 and all(sub in patched for sub in case.expected_substrings):
                        tp += 1
                        repaired += 1
                    else:
                        fn += 1
                        failures.append(f"{case.case_id}: expected repair {case.expected_substrings}, got:\n{patched}")
                else:
                    fn += 1
                    failures.append(f"{case.case_id}: missed vulnerable sink")
            else:
                if detected == 0 and patched == case.code:
                    tn += 1
                else:
                    fp += 1
                    failures.append(f"{case.case_id}: false positive (detected={detected})")

    total = len(cases)
    precision = (tp / (tp + fp) * 100.0) if (tp + fp) else 0.0
    recall = (tp / (tp + fn) * 100.0) if (tp + fn) else 0.0
    accuracy = ((tp + tn) / total * 100.0) if total else 0.0
    mean_latency = sum(latencies_ms) / len(latencies_ms) if latencies_ms else 0.0

    console = Console()
    table = Table(
        title="CodeProof Python Security Benchmark (Module 10)",
        border_style="cyan",
        header_style="bold magenta",
    )
    table.add_column("Metric", style="cyan")
    table.add_column("Value", style="bold yellow", justify="right")
    table.add_row("Total Cases", str(total))
    table.add_row("True Positives (TP)", str(tp))
    table.add_row("True Negatives (TN)", str(tn))
    table.add_row("False Positives (FP)", str(fp))
    table.add_row("False Negatives (FN)", str(fn))
    table.add_row("Repaired / Expected-Skipped", f"{repaired} / {skipped}")
    table.add_row("Precision", f"{precision:.2f}%")
    table.add_row("Recall", f"{recall:.2f}%")
    table.add_row("Overall Accuracy", f"{accuracy:.2f}%")
    table.add_row("Mean Latency", f"{mean_latency:.2f} ms")
    table.add_row("AST Syntax Errors", str(syntax_errors))
    console.print(table)

    if failures:
        console.print("[bold red]Failures:[/bold red]")
        for msg in failures:
            console.print(f"  - {msg}")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(run_python_benchmark())
