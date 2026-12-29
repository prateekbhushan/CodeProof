import ast
import json
import sys

from click.testing import CliRunner

from adapters.python_adapter import PythonExperimentalAdapter, parse_target_python_version
from cli.main import main as cli_main
from engine import run_directory_apr_engine


def test_python_cwe89_sql_injection_variants_and_skip(tmp_path):
    code = '''def q_fstring(cur, name):
    return cur.execute(f"SELECT * FROM users WHERE name = '{name}'")

def q_percent(cur, uid):
    return cur.execute("SELECT id FROM users WHERE id = %s" % uid)

def q_format(cur, email):
    return cur.executemany("DELETE FROM users WHERE email = '{}'".format(email))

def q_concat(cur, item_id):
    return cur.execute("SELECT * FROM items WHERE id = " + item_id)

def q_table_ambiguous(cur, table_name, uid):
    return cur.execute(f"SELECT * FROM {table_name} WHERE id = {uid}")

def q_safe(cur, name):
    return cur.execute("SELECT * FROM users WHERE name = ?", (name,))
'''
    src = tmp_path / "sql_cases.py"
    src.write_text(code, encoding="utf-8")
    adapter = PythonExperimentalAdapter()
    res = adapter.run(file_path=str(src), output_path=str(tmp_path / "sql.diff"))

    assert res["total_detected"] == 5
    assert res["verified_count"] == 4
    assert res["skipped_count"] == 1
    patched = res["patched_code"]
    ast.parse(patched)
    assert "cur.execute('SELECT * FROM users WHERE name = ?', (name,))" in patched
    assert "cur.execute('SELECT id FROM users WHERE id = ?', (uid,))" in patched
    assert "cur.executemany('DELETE FROM users WHERE email = ?', (email,))" in patched
    assert "cur.execute('SELECT * FROM items WHERE id = ?', (item_id,))" in patched
    assert 'f"SELECT * FROM {table_name} WHERE id = {uid}"' in patched


def test_python_cwe22_path_traversal_guard_and_controls(tmp_path):
    code = '''import os
from pathlib import Path

def read_join(base_dir, fname):
    return open(os.path.join(base_dir, fname), "r")

def read_bare_unknown(raw_path):
    return open(raw_path, "r")

def read_literal():
    return open("config.json", "r")

def read_guarded(base_dir, fname):
    base = os.path.realpath(base_dir)
    target = os.path.realpath(os.path.join(base_dir, fname))
    if os.path.commonpath([base, target]) != base:
        raise ValueError("escape")
    return open(target, "r")
'''
    src = tmp_path / "paths.py"
    src.write_text(code, encoding="utf-8")
    adapter = PythonExperimentalAdapter()
    res = adapter.run(file_path=str(src), output_path=str(tmp_path / "paths.diff"))

    assert res["total_detected"] == 2
    assert res["verified_count"] == 1
    assert res["skipped_count"] == 1
    patched = res["patched_code"]
    ast.parse(patched)
    assert "os.path.realpath(base_dir)" in patched
    assert "os.path.commonpath(" in patched
    assert 'raise ValueError("Path traversal prevented")' in patched
    assert 'open(raw_path, "r")' in patched
    assert 'open("config.json", "r")' in patched


def test_python_cwe798_hardcoded_credentials_and_controls(tmp_path):
    code = '''API_KEY = "sk-live-123456789"
db_password: str = "S3cretPass!"
EMPTY_SECRET = ""
PLACEHOLDER_KEY = "YOUR_API_KEY"
token_url = "https://auth.example.com/token"
annot_only: str
'''
    src = tmp_path / "creds.py"
    src.write_text(code, encoding="utf-8")
    adapter = PythonExperimentalAdapter()
    res = adapter.run(file_path=str(src), output_path=str(tmp_path / "creds.diff"))

    assert res["total_detected"] == 2
    assert res["verified_count"] == 2
    assert res["skipped_count"] == 0
    patched = res["patched_code"]
    ast.parse(patched)
    assert "import os" in patched
    assert 'API_KEY = os.environ.get("API_KEY", "")' in patched
    assert 'db_password: str = os.environ.get("DB_PASSWORD", "")' in patched
    assert 'EMPTY_SECRET = ""' in patched
    assert 'PLACEHOLDER_KEY = "YOUR_API_KEY"' in patched
    assert 'token_url = "https://auth.example.com/token"' in patched


def test_python_target_version_parsing_future_safe():
    tree_cur, note_cur = parse_target_python_version("x = 1\n", target_py_version="3.11")
    assert isinstance(tree_cur, ast.Module)
    assert note_cur is None

    future_ver = f"{sys.version_info[0]}.{sys.version_info[1] + 5}"
    tree_fut, note_fut = parse_target_python_version("x = 1\n", target_py_version=future_ver)
    assert isinstance(tree_fut, ast.Module)
    assert note_fut is not None and future_ver in note_fut


def test_cli_python_routing_json_md_and_no_prompt(tmp_path):
    code = '''def parse_val(raw):
    return eval(raw)

SECRET_KEY = "hardcoded-value-xyz"
'''
    src = tmp_path / "app.py"
    src.write_text(code, encoding="utf-8")
    repaired_out = tmp_path / "app_fixed.py"
    json_out = tmp_path / "app.json"
    md_out = tmp_path / "app.md"
    diff_out = tmp_path / "app.diff"

    runner = CliRunner()
    res = runner.invoke(
        cli_main,
        [
            "-f", str(src),
            "-o", str(diff_out),
            "--repaired-out", str(repaired_out),
            "--json", str(json_out),
            "--report-md", str(md_out),
            "--no-prompt",
        ],
    )
    assert res.exit_code == 0, res.output
    assert "Overwrite original file" not in res.output
    # Original untouched
    assert src.read_text(encoding="utf-8") == code
    fixed_text = repaired_out.read_text(encoding="utf-8")
    ast.parse(fixed_text)
    assert "ast.literal_eval(raw)" in fixed_text
    assert 'os.environ.get("SECRET_KEY", "")' in fixed_text

    payload = json.loads(json_out.read_text(encoding="utf-8"))
    assert payload["schema_version"] == "1.1.0"
    assert payload["summary"]["total_detected"] == 2
    assert payload["summary"]["verified_count"] == 2
    required_keys = {
        "file", "function", "sink", "cwe",
        "original_line", "working_line", "status",
        "slice_lines", "smt_assertion", "verifier_summary", "patch_preview",
    }
    for sink in payload["sinks"]:
        assert required_keys.issubset(sink.keys())
    assert md_out.exists()


def test_directory_scan_lang_default_c_vs_auto_and_python(tmp_path):
    src_dir = tmp_path / "src"
    src_dir.mkdir()
    (src_dir / "a.c").write_text('#include <string.h>\nvoid f(const char *s) { char b[8]; strcpy(b, s); }\n', encoding="utf-8")
    (src_dir / "b.py").write_text('def g(x): return eval(x)\n', encoding="utf-8")

    # Default stays C-only
    c_only = run_directory_apr_engine(str(src_dir), out_dir=str(tmp_path / "out_c"), skip_dynamic=True)
    assert c_only["files_scanned"] == 1
    assert c_only["files"][0]["file"] == "a.c"

    # --lang auto scans both .c and .py
    both = run_directory_apr_engine(str(src_dir), out_dir=str(tmp_path / "out_auto"), skip_dynamic=True, lang="auto")
    assert both["files_scanned"] == 2
    assert {f["file"] for f in both["files"]} == {"a.c", "b.py"}

    # --lang python scans only .py
    py_only = run_directory_apr_engine(str(src_dir), out_dir=str(tmp_path / "out_py"), skip_dynamic=True, lang="python")
    assert py_only["files_scanned"] == 1
    assert py_only["files"][0]["file"] == "b.py"


def test_fix_wizard_cancel_discard_save_apply_and_c_std(tmp_path, monkeypatch):
    import cli.wizard as wiz_mod

    py_code = "def parse(raw):\n    return eval(raw)\n"
    py_file = tmp_path / "wiz.py"
    py_file.write_text(py_code, encoding="utf-8")
    runner = CliRunner()

    # 1. Cancel leaves file untouched
    r_cancel = runner.invoke(cli_main, ["fix", str(py_file)], input="\n\nn\n")
    assert r_cancel.exit_code == 0, r_cancel.output
    assert "Cancelled" in r_cancel.output
    assert py_file.read_text(encoding="utf-8") == py_code

    # 2. Confirm + Discard leaves file untouched
    r_discard = runner.invoke(cli_main, ["fix", str(py_file)], input="\n\nconfirm\n3\n")
    assert r_discard.exit_code == 0, r_discard.output
    assert "Discarded" in r_discard.output
    assert py_file.read_text(encoding="utf-8") == py_code

    # 3. Confirm + Save copy writes destination without modifying original
    copy_dest = tmp_path / "wiz_copy.py"
    r_save = runner.invoke(cli_main, ["fix", str(py_file)], input=f"\n\nconfirm\n2\n{copy_dest}\n")
    assert r_save.exit_code == 0, r_save.output
    assert py_file.read_text(encoding="utf-8") == py_code
    assert "ast.literal_eval(raw)" in copy_dest.read_text(encoding="utf-8")

    # 4. Confirm + Apply in place updates file inside tmp_path
    r_apply = runner.invoke(cli_main, ["fix", str(py_file)], input="\n\ny\n1\n")
    assert r_apply.exit_code == 0, r_apply.output
    assert "ast.literal_eval(raw)" in py_file.read_text(encoding="utf-8")

    # 5. C standard flag forwarding (-std=c17)
    c_file = tmp_path / "wiz.c"
    c_file.write_text('#include <stdio.h>\n#include <string.h>\nvoid f(const char *s) { char b[16]; strcpy(b, s); }\n', encoding="utf-8")
    captured = {}
    real_run_apr = wiz_mod.run_apr_engine

    def spy_run_apr(*args, **kwargs):
        captured["extra_flags"] = kwargs.get("extra_flags")
        captured["compile_check"] = kwargs.get("compile_check")
        return real_run_apr(*args, **kwargs)

    monkeypatch.setattr(wiz_mod, "run_apr_engine", spy_run_apr)
    r_c = runner.invoke(cli_main, ["fix", str(c_file)], input="C\nc17\nconfirm\n3\n")
    assert r_c.exit_code == 0, r_c.output
    assert captured["extra_flags"] == ["-std=c17"]
    assert captured["compile_check"] is True
