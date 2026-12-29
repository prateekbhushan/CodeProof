import os
import time
import pytest
from click.testing import CliRunner

from slicer.parser import parse_code
from slicer.pdg import build_pdg
from slicer.slicer import backward_slice
from verifier.z3_prover import verify_symbolic
from verifier.asan import verify_asan
from verifier.semgrep import verify_semgrep
from verifier.taint_tracer import scan_vulnerabilities
from generator.constrained_gen import validate_cfg_grammar
from cli.main import main as cli_main
from engine import run_apr_engine, run_multi_sink_apr_engine

SAMPLE_CODE = """#include <stdio.h>
#include <string.h>

void vuln_func(char *str) {
    char buffer[10];
    strcpy(buffer, str);
    printf("Buffer: %s\\n", buffer);
}

int main(int argc, char **argv) {
    if (argc > 1) {
        vuln_func(argv[1]);
    }
    return 0;
}
"""

MULTI_SINK_CODE = """#include <stdio.h>
#include <string.h>

void copy_handler(char *str) {
    char buf1[16];
    strcpy(buf1, str);
}

int concat_handler(char *extra) {
    char buf2[32];
    buf2[0] = '\\0';
    strcat(buf2, extra);
    return 0;
}

void format_handler(char *user) {
    char msg[64];
    sprintf(msg, "User: %s", user);
}

void input_handler(void) {
    char line[128];
    gets(line);
}

int mem_handler(const char *src, size_t n) {
    char raw[24];
    memcpy(raw, src, n);
    return 0;
}

void already_safe_handler(char *s) {
    char safe_buf[20];
    if (strlen(s) < 20) {
        strcpy(safe_buf, s);
    }
}

void unfixable_handler(void) {
    strcpy(NULL, 12345);
}
"""


@pytest.fixture
def temp_c_file(tmp_path):
    c_file = tmp_path / "sample.c"
    c_file.write_text(SAMPLE_CODE, encoding="utf-8")
    return str(c_file)


def test_ast_parser():
    ast_root = parse_code(SAMPLE_CODE)
    assert ast_root is not None
    assert ast_root.type_name == "translation_unit" or ast_root.type_name == "statement"
    assert len(ast_root.children) > 0


def test_pdg_builder():
    ast_root = parse_code(SAMPLE_CODE)
    pdg = build_pdg(ast_root)
    assert pdg is not None

    node_id = pdg.find_node_by_line(6)  # strcpy line
    assert node_id is not None
    node = pdg.get_node_by_id(node_id)
    assert "strcpy" in node.text


def test_slicing(temp_c_file):
    slice_res = backward_slice(temp_c_file, 6)
    assert slice_res["success"] is True
    assert 6 in slice_res["slice_lines"]
    assert "strcpy" in slice_res["slice_code"]


def test_z3_prover():
    vuln_code = SAMPLE_CODE
    z3_res_vuln = verify_symbolic("sample.c", vuln_code)
    assert z3_res_vuln["success"] is False

    secure_code = """
    void secure_func(char *str) {
        char buffer[10];
        if (strlen(str) < 10) {
            strcpy(buffer, str);
        }
    }
    """
    z3_res_secure = verify_symbolic("sample.c", secure_code)
    assert z3_res_secure["success"] is True


def test_asan_verifier():
    asan_res_vuln = verify_asan("sample.c", SAMPLE_CODE)
    assert asan_res_vuln["success"] is False

    secure_code = """
    void secure_func(char *str) {
        char buffer[10];
        if (strlen(str) < 10) {
            strcpy(buffer, str);
        }
    }
    """
    asan_res_secure = verify_asan("sample.c", secure_code)
    assert asan_res_secure["success"] is True


def test_semgrep_verifier():
    sem_res_vuln = verify_semgrep("sample.c", SAMPLE_CODE)
    assert sem_res_vuln["success"] is False

    secure_code = """
    void secure_func(char *str) {
        char buffer[10];
        if (strlen(str) < 10) {
            strcpy(buffer, str);
        }
    }
    """
    sem_res_secure = verify_semgrep("sample.c", secure_code)
    assert sem_res_secure["success"] is True


def test_engine_workflow(temp_c_file, tmp_path):
    output_patched = tmp_path / "patched.c"
    res = run_apr_engine(
        file_path=temp_c_file,
        sink_line=6,
        cwe="CWE-120",
        output_path=str(output_patched)
    )

    assert res["success"] is True
    assert os.path.exists(output_patched)

    with open(output_patched, "r", encoding="utf-8") as f:
        patched_code = f.read()
    assert "strlen" in patched_code
    assert "strcpy" in patched_code


def test_single_pass_scanner_multi_cwe120_sinks():
    findings = scan_vulnerabilities(MULTI_SINK_CODE, file_path="multi.c")
    sinks_by_func = {f["function"]: f for f in findings}

    assert "copy_handler" in sinks_by_func
    assert sinks_by_func["copy_handler"]["sink_name"] == "strcpy"
    assert sinks_by_func["copy_handler"]["cwe"] == "CWE-120"
    assert sinks_by_func["copy_handler"]["buffer_size"] == 16

    assert "concat_handler" in sinks_by_func
    assert sinks_by_func["concat_handler"]["sink_name"] == "strcat"
    assert sinks_by_func["concat_handler"]["buffer_size"] == 32

    assert "format_handler" in sinks_by_func
    assert sinks_by_func["format_handler"]["sink_name"] == "sprintf"
    assert sinks_by_func["format_handler"]["buffer_size"] == 64

    assert "input_handler" in sinks_by_func
    assert sinks_by_func["input_handler"]["sink_name"] == "gets"
    assert sinks_by_func["input_handler"]["buffer_size"] == 128

    assert "mem_handler" in sinks_by_func
    assert sinks_by_func["mem_handler"]["sink_name"] == "memcpy"
    assert sinks_by_func["mem_handler"]["buffer_size"] == 24

    assert "already_safe_handler" not in sinks_by_func
    assert "unfixable_handler" in sinks_by_func


def test_multi_sink_repair_with_offset_tracking_and_skip(tmp_path):
    src_file = tmp_path / "multi_vuln.c"
    src_file.write_text(MULTI_SINK_CODE, encoding="utf-8")
    diff_file = tmp_path / "patch.diff"

    res = run_multi_sink_apr_engine(
        file_path=str(src_file),
        output_path=str(diff_file),
        skip_dynamic=True,
        save_fixed=True,
    )

    assert res["success"] is True
    assert res["mode"] == "multi"
    assert res["verified_count"] == 5
    assert res["skipped_count"] == 1
    assert os.path.exists(diff_file)

    fixed_file = tmp_path / "repaired_multi_vuln.c"
    assert res["fixed_output_path"] == str(fixed_file)
    assert fixed_file.exists()

    repaired_code = fixed_file.read_text(encoding="utf-8")
    assert "if (strlen(str) < 16)" in repaired_code
    assert "if (strlen(buf2) + strlen(extra) < 32)" in repaired_code
    assert 'snprintf(msg, 64, "User: %s", user);' in repaired_code
    assert "fgets(line, 128, stdin);" in repaired_code
    assert "if (n <= 24)" in repaired_code
    assert "strcpy(NULL, 12345);" in repaired_code
    assert "return -1;" in repaired_code

    statuses = {s["function"]: s["status"] for s in res["sinks"]}
    assert statuses["copy_handler"] == "VERIFIED"
    assert statuses["concat_handler"] == "VERIFIED"
    assert statuses["format_handler"] == "VERIFIED"
    assert statuses["input_handler"] == "VERIFIED"
    assert statuses["mem_handler"] == "VERIFIED"
    assert statuses["unfixable_handler"] == "SKIPPED"


def test_cli_optional_sink_line_and_save_fixed(tmp_path):
    src_file = tmp_path / "cli_multi.c"
    src_file.write_text(MULTI_SINK_CODE, encoding="utf-8")
    diff_file = tmp_path / "cli_patch.diff"

    runner = CliRunner()
    result = runner.invoke(
        cli_main,
        ["-f", str(src_file), "-o", str(diff_file), "--save-fixed", "--skip-dynamic"],
    )

    assert result.exit_code == 0
    assert "Full-File Vulnerability Repair Summary" in result.output
    assert "copy_handler" in result.output
    assert "VERIFIED" in result.output
    assert "SKIPPED" in result.output
    assert diff_file.exists()
    assert (tmp_path / "repaired_cli_multi.c").exists()


def test_cli_single_sink_mode_preserved(temp_c_file, tmp_path):
    diff_file = tmp_path / "single.diff"
    runner = CliRunner()
    result = runner.invoke(
        cli_main,
        ["-f", temp_c_file, "-s", "6", "-o", str(diff_file), "--skip-dynamic"],
    )

    assert result.exit_code == 0
    assert "Program Vulnerability Successfully Remediated & Verified!" in result.output
    assert diff_file.exists()


def test_large_file_1000_lines_performance(tmp_path):
    parts = ["#include <stdio.h>\n#include <string.h>\n\n"]
    for i in range(20):
        parts.append(f"void handler_{i}(char *input_{i}) {{\n")
        parts.append(f"    char buf_{i}[{16 + i}];\n")
        for j in range(45):
            parts.append(f"    int pad_{i}_{j} = {j};\n")
        if i % 4 == 0:
            parts.append(f"    strcpy(buf_{i}, input_{i});\n")
        elif i % 4 == 1:
            parts.append(f"    strcat(buf_{i}, input_{i});\n")
        elif i % 4 == 2:
            parts.append(f'    sprintf(buf_{i}, "%s", input_{i});\n')
        else:
            parts.append(f"    memcpy(buf_{i}, input_{i}, 64);\n")
        parts.append("}\n\n")

    large_code = "".join(parts)
    assert len(large_code.splitlines()) > 1000

    large_file = tmp_path / "large_1000.c"
    large_file.write_text(large_code, encoding="utf-8")
    diff_file = tmp_path / "large.diff"

    t0 = time.perf_counter()
    res = run_apr_engine(
        file_path=str(large_file),
        sink_line=None,
        output_path=str(diff_file),
        skip_dynamic=True,
        save_fixed=True,
    )
    elapsed = time.perf_counter() - t0

    assert res["success"] is True
    assert res["total_detected"] == 20
    assert res["verified_count"] == 20
    assert elapsed < 5.0


def test_heap_malloc_and_calloc_bounds_repair(tmp_path):
    code = """#include <stdlib.h>
#include <string.h>

int copy_heap(const char *src) {
    char *heap_buf = (char *)malloc(24);
    if (!heap_buf) return -1;
    strcpy(heap_buf, src);
    free(heap_buf);
    heap_buf = NULL;
    return 0;
}
"""
    c_file = tmp_path / "heap.c"
    c_file.write_text(code, encoding="utf-8")
    diff_file = tmp_path / "heap.diff"

    res = run_multi_sink_apr_engine(
        file_path=str(c_file),
        output_path=str(diff_file),
        skip_dynamic=True,
        save_fixed=True,
    )
    assert res["success"] is True
    assert res["verified_count"] == 1
    assert "if (strlen(src) < 24)" in res["patched_code"]


def test_struct_field_and_sscanf_repair(tmp_path):
    code = """#include <stdio.h>
#include <string.h>

struct Packet {
    char header[20];
};

int parse_pkt(const char *raw, struct Packet *pkt) {
    char tag[12];
    sscanf(raw, "%s %s", pkt->header, tag);
    return 0;
}
"""
    c_file = tmp_path / "pkt.c"
    c_file.write_text(code, encoding="utf-8")
    diff_file = tmp_path / "pkt.diff"

    res = run_multi_sink_apr_engine(
        file_path=str(c_file),
        output_path=str(diff_file),
        skip_dynamic=True,
        save_fixed=True,
    )
    assert res["success"] is True
    assert res["verified_count"] == 1
    assert 'sscanf(raw, "%19s %11s", pkt->header, tag);' in res["patched_code"]


def test_cwe416_use_after_free_detection_and_repair(tmp_path):
    code = """#include <stdio.h>
#include <stdlib.h>

void process_node(void) {
    char *ptr = (char *)malloc(16);
    if (!ptr) return;
    ptr[0] = 'A';
    free(ptr);
    printf("%c\\n", *ptr);
}
"""
    c_file = tmp_path / "uaf.c"
    c_file.write_text(code, encoding="utf-8")
    diff_file = tmp_path / "uaf.diff"

    res = run_multi_sink_apr_engine(
        file_path=str(c_file),
        output_path=str(diff_file),
        skip_dynamic=True,
        save_fixed=True,
    )
    assert res["success"] is True
    assert res["verified_count"] == 1
    assert "if (ptr != NULL)" in res["patched_code"]


def test_tree_sitter_syntax_validator():
    assert validate_cfg_grammar('printf("%s", msg);') is True
    assert validate_cfg_grammar('if (strlen(src) < 16) { strcpy(dst, src); }') is True
    assert validate_cfg_grammar('if (scanf("%s", buf) != 1) {') is False


def test_multiline_if_guarded_scanf_repair(tmp_path):
    code = """#include <stdio.h>

int parse_cli_credentials(void) {
    char access_token[20];
    printf("Enter access token: ");
    if (scanf("%s", access_token) != 1) {
        return -1;
    }
    printf("Token accepted.\\n");
    return 0;
}
"""
    c_file = tmp_path / "cli_cred.c"
    c_file.write_text(code, encoding="utf-8")
    diff_file = tmp_path / "cli_cred.diff"

    res = run_multi_sink_apr_engine(
        file_path=str(c_file),
        output_path=str(diff_file),
        skip_dynamic=True,
        save_fixed=True,
    )
    assert res["success"] is True
    assert res["verified_count"] == 1
    assert res["skipped_count"] == 0
    assert 'if (scanf("%19s", access_token) != 1) {' in res["patched_code"]
    assert res["patched_code"].count("{") == res["patched_code"].count("}")
    ast_root = parse_code(res["patched_code"])
    assert ast_root is not None


def test_cli_overwrite_prompt_approved_and_auto_yes(tmp_path):
    src_file = tmp_path / "approve.c"
    src_file.write_text(MULTI_SINK_CODE, encoding="utf-8")
    diff_file = tmp_path / "approve.diff"

    runner = CliRunner()
    res_y = runner.invoke(
        cli_main,
        ["-f", str(src_file), "-o", str(diff_file), "--save-fixed", "--skip-dynamic"],
        input="y\n",
    )

    assert res_y.exit_code == 0
    assert "Consolidated Patch Diff" in res_y.output
    assert "Overwrite original file" in res_y.output
    assert "[y/N]:" in res_y.output
    assert "Original source file updated:" in res_y.output
    updated_text = src_file.read_text(encoding="utf-8")
    assert "if (strlen(str) < 16)" in updated_text
    assert (tmp_path / "repaired_approve.c").exists()
    assert diff_file.exists()

    # Verify non-interactive --yes / -y auto-approves without prompting
    src_auto = tmp_path / "auto_yes.c"
    src_auto.write_text(MULTI_SINK_CODE, encoding="utf-8")
    diff_auto = tmp_path / "auto_yes.diff"
    res_auto = runner.invoke(
        cli_main,
        ["-f", str(src_auto), "-o", str(diff_auto), "--skip-dynamic", "-y"],
    )
    assert res_auto.exit_code == 0
    assert "Overwrite original file" not in res_auto.output
    assert "Original source file updated:" in res_auto.output
    assert "if (strlen(str) < 16)" in src_auto.read_text(encoding="utf-8")


def test_cli_overwrite_prompt_declined_preserves_original(tmp_path):
    src_file = tmp_path / "decline.c"
    src_file.write_text(MULTI_SINK_CODE, encoding="utf-8")
    diff_file = tmp_path / "decline.diff"

    runner = CliRunner()
    res_n = runner.invoke(
        cli_main,
        ["-f", str(src_file), "-o", str(diff_file), "--save-fixed", "--skip-dynamic"],
        input="n\n",
    )

    assert res_n.exit_code == 0
    assert "Consolidated Patch Diff" in res_n.output
    assert "Overwrite original file" in res_n.output
    assert "Skipped overwriting original file:" in res_n.output
    assert src_file.read_text(encoding="utf-8") == MULTI_SINK_CODE
    assert diff_file.exists()
    assert (tmp_path / "repaired_decline.c").exists()

    # Pressing Enter (empty input on [y/N]) also declines safely
    res_enter = runner.invoke(
        cli_main,
        ["-f", str(src_file), "-o", str(diff_file), "--skip-dynamic"],
        input="\n",
    )
    assert res_enter.exit_code == 0
    assert "Skipped overwriting original file:" in res_enter.output
    assert src_file.read_text(encoding="utf-8") == MULTI_SINK_CODE


def test_cli_invalid_and_missing_input_file_handling(tmp_path):
    runner = CliRunner()

    missing_path = tmp_path / "does_not_exist.c"
    res_missing = runner.invoke(cli_main, ["-f", str(missing_path), "--skip-dynamic"])
    assert res_missing.exit_code != 0
    assert "does not exist" in res_missing.output

    res_dir = runner.invoke(cli_main, ["-f", str(tmp_path), "--skip-dynamic"])
    assert res_dir.exit_code != 0
    assert "not a regular file" in res_dir.output

    eng_dir = run_apr_engine(file_path=str(tmp_path), skip_dynamic=True)
    assert eng_dir["success"] is False
    assert "not a regular file" in eng_dir["error"]


def test_cli_non_utf8_read_and_preview_outputs(tmp_path):
    src_file = tmp_path / "latin1_comment.c"
    raw_bytes = (
        b"#include <string.h>\n"
        b"// Non-UTF8 comment: \xff\xfe\xfd\n"
        b"void copy_note(const char *src) {\n"
        b"    char note[16];\n"
        b"    strcpy(note, src);\n"
        b"}\n"
    )
    src_file.write_bytes(raw_bytes)

    diff_file = tmp_path / "out" / "custom.diff"
    custom_repaired = tmp_path / "preview" / "custom_repaired.c"

    runner = CliRunner()
    res = runner.invoke(
        cli_main,
        [
            "-f", str(src_file),
            "-o", str(diff_file),
            "--repaired-out", str(custom_repaired),
            "--skip-dynamic",
        ],
        input="n\n",
    )

    assert res.exit_code == 0
    assert "Consolidated Patch Diff Exported To:" in res.output
    assert "Repaired C Source Exported To:" in res.output
    assert diff_file.exists()
    assert custom_repaired.exists()
    assert "if (strlen(src) < 16)" in diff_file.read_text(encoding="utf-8")
    assert "if (strlen(src) < 16)" in custom_repaired.read_text(encoding="utf-8")
    assert src_file.read_bytes() == raw_bytes


def test_cli_overwrite_prompt_arbitrary_text_declines(tmp_path):
    src_file = tmp_path / "arbitrary.c"
    src_file.write_text(MULTI_SINK_CODE, encoding="utf-8")
    diff_file = tmp_path / "arbitrary.diff"

    runner = CliRunner()
    for user_input in ("maybe\n", "NO\n"):
        res = runner.invoke(
            cli_main,
            ["-f", str(src_file), "-o", str(diff_file), "--skip-dynamic"],
            input=user_input,
        )
        assert res.exit_code == 0
        assert "Overwrite original file" in res.output
        assert "Skipped overwriting original file:" in res.output
        assert src_file.read_text(encoding="utf-8") == MULTI_SINK_CODE


def test_cli_no_prompt_when_no_verified_repairs(tmp_path):
    runner = CliRunner()

    # Case 1: Clean file with 0 vulnerable sinks
    safe_code = """#include <string.h>
void safe_fn(const char *s) {
    char buf[16];
    if (strlen(s) < 16) {
        strcpy(buf, s);
    }
}
"""
    safe_file = tmp_path / "safe.c"
    safe_file.write_text(safe_code, encoding="utf-8")
    safe_diff = tmp_path / "safe.diff"

    res_safe = runner.invoke(
        cli_main,
        ["-f", str(safe_file), "-o", str(safe_diff), "--skip-dynamic"],
    )
    assert res_safe.exit_code == 0
    assert "Overwrite original file" not in res_safe.output
    assert "Original source file updated:" not in res_safe.output

    # Case 2: Unfixable sink (0 verified repairs)
    unfixable_code = """#include <string.h>
void bad_fn(void) {
    strcpy(NULL, 12345);
}
"""
    bad_file = tmp_path / "bad.c"
    bad_file.write_text(unfixable_code, encoding="utf-8")
    bad_diff = tmp_path / "bad.diff"

    res_bad = runner.invoke(
        cli_main,
        ["-f", str(bad_file), "-o", str(bad_diff), "--skip-dynamic"],
    )
    assert res_bad.exit_code != 0
    assert "Overwrite original file" not in res_bad.output
    assert bad_file.read_text(encoding="utf-8") == unfixable_code


def test_cli_overwrite_oserror_handled_gracefully(tmp_path):
    import stat

    src_file = tmp_path / "readonly.c"
    src_file.write_text(MULTI_SINK_CODE, encoding="utf-8")
    diff_file = tmp_path / "readonly.diff"

    os.chmod(src_file, stat.S_IREAD)
    try:
        runner = CliRunner()
        res = runner.invoke(
            cli_main,
            ["-f", str(src_file), "-o", str(diff_file), "--skip-dynamic"],
            input="y\n",
        )
    finally:
        os.chmod(src_file, stat.S_IREAD | stat.S_IWRITE)

    assert res.exit_code != 0
    assert "Failed to overwrite original file" in res.output
    assert "Traceback" not in res.output
    assert src_file.read_text(encoding="utf-8") == MULTI_SINK_CODE


def test_language_adapter_registry_and_resolution():
    from adapters import get_adapter, resolve_language, CLanguageAdapter, PythonExperimentalAdapter

    assert resolve_language("firmware.c") == "c"
    assert resolve_language("header.h") == "c"
    assert resolve_language("unknown.ext") == "c"
    assert resolve_language("handler.py") == "python"
    assert resolve_language("handler.txt", explicit_lang="python") == "python"
    assert resolve_language("handler.py", explicit_lang="c") == "c"

    c_adapter = get_adapter("firmware.c")
    py_adapter = get_adapter("handler.py")
    assert isinstance(c_adapter, CLanguageAdapter)
    assert c_adapter.experimental is False
    assert isinstance(py_adapter, PythonExperimentalAdapter)
    assert py_adapter.experimental is True

    with pytest.raises(ValueError, match="Unsupported language"):
        resolve_language("firmware.c", explicit_lang="rust")


def test_experimental_python_adapter_cli_and_engine(tmp_path):
    py_code = """def parse_item(raw):
    return eval(raw)

def run_dynamic(cmd):
    exec(cmd)
"""
    py_file = tmp_path / "demo.py"
    py_file.write_text(py_code, encoding="utf-8")
    diff_file = tmp_path / "py_patch.diff"

    runner = CliRunner()
    res = runner.invoke(
        cli_main,
        ["-f", str(py_file), "-o", str(diff_file), "--save-fixed", "--skip-dynamic"],
        input="n\n",
    )
    assert res.exit_code == 0
    assert "python (experimental)" in res.output
    assert "parse_item" in res.output
    assert "VERIFIED" in res.output
    assert "SKIPPED" in res.output
    assert diff_file.exists()
    repaired_py = tmp_path / "repaired_demo.py"
    assert repaired_py.exists()
    repaired_text = repaired_py.read_text(encoding="utf-8")
    assert "import ast" in repaired_text
    assert "ast.literal_eval(raw)" in repaired_text
    assert py_file.read_text(encoding="utf-8") == py_code

    # Unsupported --lang fails cleanly in CLI
    res_bad_lang = runner.invoke(
        cli_main,
        ["-f", str(py_file), "--lang", "rust", "--skip-dynamic"],
    )
    assert res_bad_lang.exit_code != 0
    assert "Unsupported language" in res_bad_lang.output

    # Explicit --lang c keeps C flow unchanged
    c_file = tmp_path / "explicit_c.c"
    c_file.write_text(SAMPLE_CODE, encoding="utf-8")
    c_diff = tmp_path / "explicit_c.diff"
    res_c = runner.invoke(
        cli_main,
        ["-f", str(c_file), "-o", str(c_diff), "--lang", "c", "--skip-dynamic"],
        input="n\n",
    )
    assert res_c.exit_code == 0
    assert "if (strlen(str) < 10)" in c_diff.read_text(encoding="utf-8")


def test_experimental_python_yaml_safe_load_and_guards(tmp_path):
    import ast as py_ast

    py_code = """import yaml

def load_cfg(raw, custom_loader):
    a = yaml.load(raw)
    b = yaml.unsafe_load(raw)
    c = yaml.load(raw, Loader=yaml.SafeLoader)
    d = yaml.load(raw, Loader=custom_loader)
    e = eval(raw)
    return a, b, c, d, e
"""
    py_file = tmp_path / "yaml_cfg.py"
    py_file.write_text(py_code, encoding="utf-8")
    diff_file = tmp_path / "yaml_cfg.diff"

    res = run_apr_engine(
        file_path=str(py_file),
        output_path=str(diff_file),
        skip_dynamic=True,
        save_fixed=True,
    )
    assert res["success"] is True
    assert res["language"] == "python"
    assert res["experimental"] is True
    assert res["verified_count"] == 3  # yaml.load, yaml.unsafe_load, eval
    assert res["skipped_count"] == 1   # yaml.load with custom_loader left untouched
    assert diff_file.exists()

    repaired_file = tmp_path / "repaired_yaml_cfg.py"
    assert repaired_file.exists()
    repaired_text = repaired_file.read_text(encoding="utf-8")
    py_ast.parse(repaired_text)
    assert "a = yaml.safe_load(raw)" in repaired_text
    assert "b = yaml.safe_load(raw)" in repaired_text
    assert "c = yaml.load(raw, Loader=yaml.SafeLoader)" in repaired_text
    assert "d = yaml.load(raw, Loader=custom_loader)" in repaired_text
    assert "e = ast.literal_eval(raw)" in repaired_text
    assert "import ast" in repaired_text

    # Without `import yaml`, generic `.load()` calls are not rewritten
    no_yaml_code = """def load_other(obj, data):
    return obj.load(data)
"""
    no_yaml_file = tmp_path / "other.py"
    no_yaml_file.write_text(no_yaml_code, encoding="utf-8")
    no_yaml_diff = tmp_path / "other.diff"
    res_other = run_apr_engine(
        file_path=str(no_yaml_file),
        output_path=str(no_yaml_diff),
        skip_dynamic=True,
    )
    assert res_other["success"] is True
    assert res_other["total_detected"] == 0
    assert res_other["patched_code"] == no_yaml_code


def test_cli_preview_diff_option(tmp_path, monkeypatch):
    import cli.main as cli_mod

    src_file = tmp_path / "preview_target.c"
    src_file.write_text(MULTI_SINK_CODE, encoding="utf-8")
    diff_file = tmp_path / "preview_target.diff"

    recorded_cmds = []

    def fake_run(cmd, **kwargs):
        recorded_cmds.append(cmd)
        return None

    monkeypatch.setattr(cli_mod.shutil, "which", lambda name: "C:/fake/code.cmd" if name == "code" else None)
    monkeypatch.setattr(cli_mod.subprocess, "run", fake_run)

    runner = CliRunner()
    res = runner.invoke(
        cli_main,
        ["-f", str(src_file), "-o", str(diff_file), "--save-fixed", "--skip-dynamic", "--preview-diff"],
        input="n\n",
    )

    assert res.exit_code == 0
    assert len(recorded_cmds) == 1
    assert recorded_cmds[0][0] == "C:/fake/code.cmd"
    assert recorded_cmds[0][1] == "--diff"
    assert os.path.abspath(src_file) == recorded_cmds[0][2]
    assert os.path.abspath(tmp_path / "repaired_preview_target.c") == recorded_cmds[0][3]
    assert "Opened side-by-side diff in VS Code:" in res.output
    assert "Overwrite original file" in res.output
    assert src_file.read_text(encoding="utf-8") == MULTI_SINK_CODE

    # Missing `code` on PATH gracefully skips editor preview and still prompts
    monkeypatch.setattr(cli_mod.shutil, "which", lambda name: None)
    res_no_code = runner.invoke(
        cli_main,
        ["-f", str(src_file), "-o", str(diff_file), "--skip-dynamic", "--editor-diff"],
        input="n\n",
    )
    assert res_no_code.exit_code == 0
    assert "not found on PATH" in res_no_code.output
    assert "Overwrite original file" in res_no_code.output


def test_cwe190_malloc_calloc_overflow_detection_and_repair(tmp_path):
    import tree_sitter
    import tree_sitter_c

    c_code = """#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>

int *alloc_ints(size_t count) {
    int *arr = (int *)malloc(count * sizeof(int));
    return arr;
}

void *alloc_grid(size_t rows, size_t cols) {
    void *grid = calloc(rows, cols);
    return grid;
}

char *alloc_plus_one(size_t len) {
    char *s = (char *)malloc(len + 1);
    return s;
}

int *already_guarded_alloc(size_t count) {
    if (count > SIZE_MAX / sizeof(int)) {
        return NULL;
    }
    return (int *)malloc(count * sizeof(int));
}

int *const_alloc(void) {
    return (int *)malloc(4 * sizeof(int));
}
"""
    findings = scan_vulnerabilities(c_code, file_path="alloc.c")
    funcs = {f["function"]: f for f in findings}
    assert set(funcs.keys()) == {"alloc_ints", "alloc_grid", "alloc_plus_one"}
    assert funcs["alloc_ints"]["cwe"] == "CWE-190"
    assert funcs["alloc_ints"]["sink_name"] == "malloc"
    assert funcs["alloc_grid"]["cwe"] == "CWE-190"
    assert funcs["alloc_grid"]["sink_name"] == "calloc"
    assert funcs["alloc_plus_one"]["cwe"] == "CWE-190"
    assert funcs["alloc_plus_one"]["sink_name"] == "malloc"
    assert "already_guarded_alloc" not in funcs
    assert "const_alloc" not in funcs

    # Z3 symbolic check catches unguarded and insufficiently guarded allocations
    z3_vuln = verify_symbolic(
        "alloc.c",
        "int *f(size_t count) { int *p = (int *)malloc(count * sizeof(int)); return p; }",
    )
    assert z3_vuln["success"] is False
    assert z3_vuln["counterexample"] is not None

    z3_bad_guard = verify_symbolic(
        "alloc.c",
        "int *f(size_t count) { if (count > SIZE_MAX) return NULL; return (int *)malloc(count * sizeof(int)); }",
    )
    assert z3_bad_guard["success"] is False

    z3_safe_mul = verify_symbolic(
        "alloc.c",
        "int *f(size_t count) { if (count > SIZE_MAX / sizeof(int)) return NULL; return (int *)malloc(count * sizeof(int)); }",
    )
    assert z3_safe_mul["success"] is True

    z3_safe_calloc = verify_symbolic(
        "alloc.c",
        "void *f(size_t a, size_t b) { if (b != 0 && a > SIZE_MAX / b) return NULL; return calloc(a, b); }",
    )
    assert z3_safe_calloc["success"] is True

    c_file = tmp_path / "alloc_vuln.c"
    c_file.write_text(c_code, encoding="utf-8")
    diff_file = tmp_path / "alloc_vuln.diff"

    res = run_multi_sink_apr_engine(
        file_path=str(c_file),
        output_path=str(diff_file),
        skip_dynamic=True,
        save_fixed=True,
    )
    assert res["success"] is True
    assert res["total_detected"] == 3
    assert res["verified_count"] == 3
    assert res["skipped_count"] == 0

    repaired = res["patched_code"]
    assert "count > SIZE_MAX / sizeof(int)" in repaired
    assert "cols != 0 && rows > SIZE_MAX / cols" in repaired
    assert "len > SIZE_MAX - 1" in repaired
    assert "return NULL;" in repaired

    # Validate full repaired C file with tree-sitter-c
    ts_lang = tree_sitter.Language(tree_sitter_c.language())
    ts_parser = tree_sitter.Parser(ts_lang)
    tree = ts_parser.parse(bytes(repaired, "utf8"))
    assert tree.root_node.has_error is False

    # Single-sink CWE-190 mode also succeeds
    single_file = tmp_path / "single_cwe190.c"
    single_file.write_text(
        "#include <stdlib.h>\nint *mk(size_t n) {\n    return (int *)malloc(n * sizeof(int));\n}\n",
        encoding="utf-8",
    )
    single_diff = tmp_path / "single_cwe190.diff"
    single_res = run_apr_engine(
        file_path=str(single_file),
        sink_line=3,
        cwe="CWE-190",
        output_path=str(single_diff),
        skip_dynamic=True,
    )
    assert single_res["success"] is True
    assert validate_cfg_grammar(single_res["patch"]) is True
    assert "((size_t)-1) / sizeof(int)" in single_res["patched_code"]


def test_single_function_pointer_aliasing_detection_and_repair(tmp_path):
    code = """#include <stdio.h>
#include <stdlib.h>
#include <string.h>

void stack_alias_chain(const char *src) {
    char buf[16];
    char *p = buf;
    char *q = p;
    strcpy(q, src);
}

int heap_alias_copy(const char *src) {
    char *heap_buf = (char *)malloc(24);
    if (!heap_buf) return -1;
    char *alias = (char *)heap_buf;
    sprintf(alias, "%s", src);
    free(heap_buf);
    return 0;
}

void reassigned_alias(const char *src) {
    char small[12];
    char large[32];
    char *ptr = small;
    ptr = large;
    strcpy(ptr, src);
}
"""
    findings = scan_vulnerabilities(code, file_path="aliases.c")
    by_func = {f["function"]: f for f in findings}
    assert set(by_func.keys()) == {"stack_alias_chain", "heap_alias_copy", "reassigned_alias"}
    assert by_func["stack_alias_chain"]["buffer_size"] == 16
    assert by_func["heap_alias_copy"]["buffer_size"] == 24
    assert by_func["reassigned_alias"]["buffer_size"] == 32

    c_file = tmp_path / "aliases.c"
    c_file.write_text(code, encoding="utf-8")
    diff_file = tmp_path / "aliases.diff"

    slice_res = backward_slice(str(c_file), by_func["stack_alias_chain"]["line"])
    assert slice_res["success"] is True
    assert "char buf[16];" in slice_res["slice_code"]
    assert "char *p = buf;" in slice_res["slice_code"]
    assert "char *q = p;" in slice_res["slice_code"]

    res = run_multi_sink_apr_engine(
        file_path=str(c_file),
        output_path=str(diff_file),
        skip_dynamic=True,
        save_fixed=True,
    )
    assert res["success"] is True
    assert res["verified_count"] == 3
    assert res["skipped_count"] == 0

    repaired = res["patched_code"]
    assert "if (strlen(src) < 16)" in repaired
    assert "strcpy(q, src);" in repaired
    assert 'snprintf(alias, 24, "%s", src);' in repaired
    assert "if (strlen(src) < 32)" in repaired
    assert "strcpy(ptr, src);" in repaired


def test_cross_function_and_unresolved_pointers_safely_skipped(tmp_path):
    code = """#include <string.h>

extern char *get_external_buf(void);

void cross_func_sink(char *p, const char *src) {
    strcpy(p, src);
}

void caller_with_local_alias(const char *src) {
    char buf[16];
    char *p = buf;
    cross_func_sink(p, src);
}

void external_ptr_sink(const char *src) {
    char *ext = get_external_buf();
    strcpy(ext, src);
}

void offset_ptr_sink(const char *src) {
    char buf[16];
    char *offset_p = buf + 4;
    strcpy(offset_p, src);
}
"""
    findings = scan_vulnerabilities(code, file_path="cross_func.c")
    by_func = {f["function"]: f for f in findings}
    assert by_func["cross_func_sink"]["buffer_size"] is None
    assert by_func["external_ptr_sink"]["buffer_size"] is None
    assert by_func["offset_ptr_sink"]["buffer_size"] is None

    c_file = tmp_path / "cross_func.c"
    c_file.write_text(code, encoding="utf-8")
    diff_file = tmp_path / "cross_func.diff"

    res = run_multi_sink_apr_engine(
        file_path=str(c_file),
        output_path=str(diff_file),
        skip_dynamic=True,
        save_fixed=True,
    )
    assert res["verified_count"] == 0
    assert res["skipped_count"] == 3
    assert res["patched_code"] == code


def test_adversarial_z3_off_by_one_boundary():
    off_by_one_code = """#include <string.h>

void copy_off_by_one(const char *src) {
    char buf[16];
    if (strlen(src) <= 16) {
        strcpy(buf, src);
    }
}
"""
    strict_safe_code = """#include <string.h>

void copy_strict_safe(const char *src) {
    char buf[16];
    if (strlen(src) < 16) {
        strcpy(buf, src);
    }
}
"""
    z3_bad = verify_symbolic("boundary.c", off_by_one_code)
    assert z3_bad["success"] is False
    assert z3_bad["counterexample"] is not None
    assert "16" in z3_bad["counterexample"]

    z3_ok = verify_symbolic("boundary.c", strict_safe_code)
    assert z3_ok["success"] is True

    sizeof_bad_code = """#include <string.h>

void copy_sizeof_off_by_one(const char *src) {
    char buf[16];
    if (strlen(src) <= sizeof(buf)) {
        strcpy(buf, src);
    }
}
"""
    sizeof_ok_code = """#include <string.h>

void copy_sizeof_strict_safe(const char *src) {
    char buf[16];
    if (strlen(src) < sizeof(buf)) {
        strcpy(buf, src);
    }
}
"""
    assert verify_symbolic("boundary_sizeof.c", sizeof_bad_code)["success"] is False
    assert verify_symbolic("boundary_sizeof.c", sizeof_ok_code)["success"] is True


def test_already_safe_snprintf_sizeof_not_flagged(tmp_path):
    from verifier.taint_tracer import verify_taint_tracer

    safe_code = """#include <stdio.h>

void format_safe(const char *src) {
    char buf[32];
    snprintf(buf, sizeof(buf), "%s", src);
}
"""
    findings = scan_vulnerabilities(safe_code, file_path="safe_fmt.c")
    assert findings == []

    taint_res = verify_taint_tracer("safe_fmt.c", safe_code, use_semgrep=False)
    assert taint_res["success"] is True

    smt_res = verify_symbolic("safe_fmt.c", safe_code)
    assert smt_res["success"] is True

    c_file = tmp_path / "safe_fmt.c"
    c_file.write_text(safe_code, encoding="utf-8")
    diff_file = tmp_path / "safe_fmt.diff"

    res = run_multi_sink_apr_engine(
        file_path=str(c_file),
        output_path=str(diff_file),
        skip_dynamic=True,
    )
    assert res["success"] is True
    assert res["total_detected"] == 0
    assert res["verified_count"] == 0
    assert res["skipped_count"] == 0
    assert res["patched_code"] == safe_code


def test_cli_skip_dynamic_and_mock_reporting(tmp_path):
    import re

    ansi_re = re.compile(r"\x1b\[[0-9;]*m")
    src_file = tmp_path / "cli_sim.c"
    src_file.write_text(MULTI_SINK_CODE, encoding="utf-8")
    diff_file = tmp_path / "cli_sim.diff"

    runner = CliRunner()
    for flag in ("--skip-dynamic", "--mock"):
        res_multi = runner.invoke(
            cli_main,
            ["-f", str(src_file), "-o", str(diff_file), flag],
            input="n\n",
        )
        plain_multi = ansi_re.sub("", res_multi.output)
        assert res_multi.exit_code == 0
        assert "ASan: SIMULATED" in plain_multi
        assert "ASan: PASS" not in plain_multi

    single_file = tmp_path / "single_sim.c"
    single_file.write_text(SAMPLE_CODE, encoding="utf-8")
    single_diff = tmp_path / "single_sim.diff"
    res_single = runner.invoke(
        cli_main,
        ["-f", str(single_file), "-s", "6", "-o", str(single_diff), "--skip-dynamic"],
        input="n\n",
    )
    plain_single = ansi_re.sub("", res_single.output)
    assert res_single.exit_code == 0
    asan_rows = [ln for ln in plain_single.splitlines() if "Dynamic Sanitizer" in ln]
    assert len(asan_rows) == 1
    assert "SIMULATED" in asan_rows[0]
    assert "PASSED" not in asan_rows[0]


def test_experimental_python_subprocess_cwe78_and_pickle_cwe502(tmp_path):
    import ast as py_ast

    py_code = """import pickle
import subprocess

def list_files():
    return subprocess.run("ls -la", shell=True, check=True)

def piped_cmd():
    return subprocess.Popen("cat data.txt | grep ok", shell=True)

def dynamic_cmd(user_cmd):
    return subprocess.check_output(user_cmd, shell=True)

def safe_cmd():
    return subprocess.call(["echo", "ok"], shell=False)

def load_blob(raw, fp):
    a = pickle.loads(raw)
    b = pickle.load(fp)
    return a, b
"""
    py_file = tmp_path / "py_sinks.py"
    py_file.write_text(py_code, encoding="utf-8")
    diff_file = tmp_path / "py_sinks.diff"

    res = run_apr_engine(
        file_path=str(py_file),
        output_path=str(diff_file),
        skip_dynamic=True,
        save_fixed=True,
    )
    assert res["success"] is True
    assert res["language"] == "python"
    assert res["total_detected"] == 5
    assert res["verified_count"] == 1
    assert res["skipped_count"] == 4

    by_func = {s["function"]: s for s in res["sinks"]}
    assert by_func["list_files"]["cwe"] == "CWE-78"
    assert by_func["list_files"]["status"] == "VERIFIED"
    assert by_func["piped_cmd"]["cwe"] == "CWE-78"
    assert by_func["piped_cmd"]["status"] == "SKIPPED"
    assert by_func["dynamic_cmd"]["cwe"] == "CWE-78"
    assert by_func["dynamic_cmd"]["status"] == "SKIPPED"

    pickle_sinks = [s for s in res["sinks"] if s["function"] == "load_blob"]
    assert len(pickle_sinks) == 2
    assert all(s["cwe"] == "CWE-502" and s["status"] == "SKIPPED" for s in pickle_sinks)
    assert all("json" in (s.get("error") or "").lower() for s in pickle_sinks)

    repaired_file = tmp_path / "repaired_py_sinks.py"
    assert repaired_file.exists()
    repaired_text = repaired_file.read_text(encoding="utf-8")
    py_ast.parse(repaired_text)
    assert "subprocess.run(['ls', '-la'], shell=False, check=True)" in repaired_text
    assert 'subprocess.Popen("cat data.txt | grep ok", shell=True)' in repaired_text
    assert "subprocess.check_output(user_cmd, shell=True)" in repaired_text
    assert "pickle.loads(raw)" in repaired_text
    assert "pickle.load(fp)" in repaired_text

    # Standalone pickle.loads file exits non-zero / skipped cleanly with 0 verified
    only_pickle = tmp_path / "only_pickle.py"
    only_pickle.write_text("import pickle\ndef parse(b):\n    return pickle.loads(b)\n", encoding="utf-8")
    only_pickle_diff = tmp_path / "only_pickle.diff"
    res_pickle = run_apr_engine(
        file_path=str(only_pickle),
        output_path=str(only_pickle_diff),
        skip_dynamic=True,
    )
    assert res_pickle["success"] is False
    assert res_pickle["total_detected"] == 1
    assert res_pickle["verified_count"] == 0
    assert res_pickle["skipped_count"] == 1
    assert res_pickle["patched_code"] == only_pickle.read_text(encoding="utf-8")


def test_macro_define_global_and_struct_capacity_resolution(tmp_path):
    c_code = """#include <stdio.h>
#include <string.h>

#define BUF_CAP 32
#define DOUBLE_CAP (BUF_CAP * 2)

static char g_buf[DOUBLE_CAP];

struct State {
    char buf[48];
};

struct Other {
    char buf[12];
};

void macro_copy(const char *src) {
    char local_buf[BUF_CAP];
    strcpy(local_buf, src);
}

void macro_format(const char *src) {
    char msg[BUF_CAP];
    sprintf(msg, "%s", src);
}

void global_copy(const char *src) {
    strcpy(g_buf, src);
}

void struct_ptr_copy(struct State *s, const char *src) {
    strcpy(s->buf, src);
}

void struct_val_format(struct State st, const char *src) {
    sprintf(st.buf, "%s", src);
}
"""
    findings = scan_vulnerabilities(c_code, file_path="caps.c")
    by_func = {f["function"]: f for f in findings}
    assert by_func["macro_copy"]["buffer_size"] == 32
    assert by_func["macro_format"]["buffer_size"] == 32
    assert by_func["global_copy"]["buffer_size"] == 64
    assert by_func["struct_ptr_copy"]["buffer_size"] == 48
    assert by_func["struct_val_format"]["buffer_size"] == 48

    c_file = tmp_path / "caps.c"
    c_file.write_text(c_code, encoding="utf-8")
    diff_file = tmp_path / "caps.diff"

    res = run_multi_sink_apr_engine(
        file_path=str(c_file),
        output_path=str(diff_file),
        skip_dynamic=True,
        save_fixed=True,
    )
    assert res["success"] is True
    assert res["total_detected"] == 5
    assert res["verified_count"] == 5
    assert res["skipped_count"] == 0

    repaired = res["patched_code"]
    assert "if (strlen(src) < 32)" in repaired
    assert 'snprintf(msg, 32, "%s", src);' in repaired
    assert "if (strlen(src) < 64)" in repaired
    assert "strcpy(g_buf, src);" in repaired
    assert "if (strlen(src) < 48)" in repaired
    assert "strcpy(s->buf, src);" in repaired
    assert 'snprintf(st.buf, 48, "%s", src);' in repaired


def test_multiline_sprintf_replacement_and_scoped_pdg(tmp_path):
    import tree_sitter
    import tree_sitter_c

    c_code = """#include <stdio.h>

void format_multiline(const char *dir, const char *name) {
    char dst[64];
    sprintf(
        dst,
        "%s/%s",
        dir,
        name);
}

void format_multiline_simple(const char *src) {
    char buf[32];
    sprintf(
        buf,
        "%s",
        src);
}
"""
    c_file = tmp_path / "multiline.c"
    c_file.write_text(c_code, encoding="utf-8")
    diff_file = tmp_path / "multiline.diff"

    res = run_multi_sink_apr_engine(
        file_path=str(c_file),
        output_path=str(diff_file),
        skip_dynamic=True,
        save_fixed=True,
    )
    assert res["success"] is True
    assert res["total_detected"] == 2
    assert res["verified_count"] == 2
    assert res["skipped_count"] == 0

    repaired = res["patched_code"]
    assert 'snprintf(dst, 64, "%s/%s", dir, name);' in repaired
    assert 'snprintf(buf, 32, "%s", src);' in repaired
    assert "sprintf(" not in repaired
    assert "dir,\n" not in repaired
    assert "        dst," not in repaired
    assert "        name);" not in repaired
    assert "        src);" not in repaired

    ts_lang = tree_sitter.Language(tree_sitter_c.language())
    ts_parser = tree_sitter.Parser(ts_lang)
    tree = ts_parser.parse(bytes(repaired, "utf8"))
    assert tree.root_node.has_error is False

    # Single-sink mode also replaces the full multi-line call cleanly
    single_c_file = tmp_path / "single_multiline.c"
    single_c_file.write_text(
        """#include <stdio.h>

void format_multiline_simple(const char *src) {
    char buf[32];
    sprintf(
        buf,
        "%s",
        src);
}
""",
        encoding="utf-8",
    )
    single_diff = tmp_path / "single_multiline.diff"
    single_res = run_apr_engine(
        file_path=str(single_c_file),
        sink_line=5,
        cwe="CWE-120",
        output_path=str(single_diff),
        skip_dynamic=True,
    )
    assert single_res["success"] is True
    assert 'snprintf(buf, 32, "%s", src);' in single_res["patched_code"]
    assert single_res["patched_code"].count("src);") == 1
    assert ts_parser.parse(bytes(single_res["patched_code"], "utf8")).root_node.has_error is False


def test_sei_cert_strcat_and_strncat_bounds(tmp_path):
    import tree_sitter
    import tree_sitter_c

    c_code = """#include <stdio.h>
#include <string.h>

#define MSG_CAP 32

void vuln_strcat_nonempty(const char *extra) {
    char buf[MSG_CAP];
    strcpy(buf, "pre:");
    strcat(buf, extra);
}

void vuln_strncat_bad_bound(const char *extra) {
    char buf[32];
    strncat(buf, extra, 32);
}

void safe_strncat_sizeof(const char *extra) {
    char buf[32];
    buf[0] = '\\0';
    strncat(buf, extra, sizeof(buf) - strlen(buf) - 1);
}

void safe_strncat_cap(const char *extra) {
    char buf[32];
    if (strlen(buf) < 32) {
        strncat(buf, extra, 32 - strlen(buf) - 1);
    }
}
"""
    findings = scan_vulnerabilities(c_code, file_path="str31.c")
    by_func = {f["function"]: f for f in findings}
    assert set(by_func.keys()) == {"vuln_strcat_nonempty", "vuln_strncat_bad_bound"}
    assert by_func["vuln_strcat_nonempty"]["sink_name"] == "strcat"
    assert by_func["vuln_strcat_nonempty"]["buffer_size"] == 32
    assert by_func["vuln_strncat_bad_bound"]["sink_name"] == "strncat"
    assert "safe_strncat_sizeof" not in by_func
    assert "safe_strncat_cap" not in by_func

    # Z3 accepts guarded cap - strlen(dst) - 1 and rejects off-by-one cap - strlen(dst)
    z3_ok = verify_symbolic(
        "str31.c",
        "void f(const char *s) { char b[32]; if (strlen(b) < 32) { strncat(b, s, 32 - strlen(b) - 1); } }",
    )
    assert z3_ok["success"] is True

    z3_off_by_one = verify_symbolic(
        "str31.c",
        "void f(const char *s) { char b[32]; if (strlen(b) < 32) { strncat(b, s, 32 - strlen(b)); } }",
    )
    assert z3_off_by_one["success"] is False

    c_file = tmp_path / "str31.c"
    c_file.write_text(c_code, encoding="utf-8")
    diff_file = tmp_path / "str31.diff"

    res = run_multi_sink_apr_engine(
        file_path=str(c_file),
        output_path=str(diff_file),
        skip_dynamic=True,
        save_fixed=True,
    )
    assert res["success"] is True
    assert res["total_detected"] == 2
    assert res["verified_count"] == 2
    assert res["skipped_count"] == 0

    repaired = res["patched_code"]
    assert "if (strlen(buf) + strlen(extra) < 32)" in repaired
    assert "if (strlen(buf) < 32)" in repaired
    assert "strncat(buf, extra, 32 - strlen(buf) - 1);" in repaired
    assert scan_vulnerabilities(repaired, file_path="str31.c") == []

    ts_parser = tree_sitter.Parser(tree_sitter.Language(tree_sitter_c.language()))
    assert ts_parser.parse(bytes(repaired, "utf8")).root_node.has_error is False


def test_sei_cert_memcpy_memmove_arr38_guards(tmp_path):
    import tree_sitter
    import tree_sitter_c

    c_code = """#include <stdio.h>
#include <string.h>

int vuln_memcpy(const char *src, size_t n) {
    char dst[24];
    memcpy(dst, src, n);
    return 0;
}

void vuln_memmove_weak_guard(const char *src, size_t n) {
    char dst[24];
    if (n > 0) {
        memmove(dst, src, n);
    }
}

int safe_memcpy_guarded(const char *src, size_t n) {
    char dst[24];
    if (n <= 24) {
        memcpy(dst, src, n);
    }
    return 0;
}

void safe_memmove_sizeof_guarded(const char *src, size_t n) {
    char dst[24];
    if (n <= sizeof(dst)) {
        memmove(dst, src, n);
    }
}

void safe_memcpy_const(const char *src) {
    char dst[24];
    memcpy(dst, src, 16);
}
"""
    findings = scan_vulnerabilities(c_code, file_path="arr38.c")
    by_func = {f["function"]: f for f in findings}
    assert set(by_func.keys()) == {"vuln_memcpy", "vuln_memmove_weak_guard"}
    assert by_func["vuln_memcpy"]["sink_name"] == "memcpy"
    assert by_func["vuln_memmove_weak_guard"]["sink_name"] == "memmove"
    assert "safe_memcpy_guarded" not in by_func
    assert "safe_memmove_sizeof_guarded" not in by_func
    assert "safe_memcpy_const" not in by_func

    assert verify_symbolic(
        "arr38.c",
        "void f(const char *s, size_t n) { char b[24]; if (n <= 24) { memcpy(b, s, n); } }",
    )["success"] is True
    assert verify_symbolic(
        "arr38.c",
        "void f(const char *s, size_t n) { char b[24]; if (n <= 25) { memcpy(b, s, n); } }",
    )["success"] is False

    c_file = tmp_path / "arr38.c"
    c_file.write_text(c_code, encoding="utf-8")
    diff_file = tmp_path / "arr38.diff"

    res = run_multi_sink_apr_engine(
        file_path=str(c_file),
        output_path=str(diff_file),
        skip_dynamic=True,
        save_fixed=True,
    )
    assert res["success"] is True
    assert res["total_detected"] == 2
    assert res["verified_count"] == 2
    assert res["skipped_count"] == 0

    repaired = res["patched_code"]
    assert "if (n <= 24)" in repaired
    assert "return -1;" in repaired
    assert "memmove(dst, src, n);" in repaired
    assert scan_vulnerabilities(repaired, file_path="arr38.c") == []

    ts_parser = tree_sitter.Parser(tree_sitter.Language(tree_sitter_c.language()))
    assert ts_parser.parse(bytes(repaired, "utf8")).root_node.has_error is False


def test_sei_cert_cwe134_format_string_printf_and_fprintf(tmp_path):
    import tree_sitter
    import tree_sitter_c

    c_code = """#include <stdio.h>

void log_bad_printf(const char *user_input) {
    printf(user_input);
}

void log_bad_fprintf(const char *user_input) {
    fprintf(
        stderr,
        user_input);
}

void log_safe_literals(const char *user_input) {
    printf("ok\\n");
    printf("%s", user_input);
    fprintf(stderr, "err: %s\\n", user_input);
}
"""
    findings = scan_vulnerabilities(c_code, file_path="fio30.c")
    by_func = {f["function"]: f for f in findings}
    assert set(by_func.keys()) == {"log_bad_printf", "log_bad_fprintf"}
    assert by_func["log_bad_printf"]["cwe"] == "CWE-134"
    assert by_func["log_bad_printf"]["sink_name"] == "printf"
    assert by_func["log_bad_fprintf"]["cwe"] == "CWE-134"
    assert by_func["log_bad_fprintf"]["sink_name"] == "fprintf"
    assert "log_safe_literals" not in by_func

    c_file = tmp_path / "fio30.c"
    c_file.write_text(c_code, encoding="utf-8")
    diff_file = tmp_path / "fio30.diff"

    res = run_multi_sink_apr_engine(
        file_path=str(c_file),
        output_path=str(diff_file),
        skip_dynamic=True,
        save_fixed=True,
    )
    assert res["success"] is True
    assert res["total_detected"] == 2
    assert res["verified_count"] == 2
    assert res["skipped_count"] == 0

    repaired = res["patched_code"]
    assert 'printf("%s", user_input);' in repaired
    assert 'fprintf(stderr, "%s", user_input);' in repaired
    assert "printf(user_input);" not in repaired
    assert scan_vulnerabilities(repaired, file_path="fio30.c") == []

    ts_parser = tree_sitter.Parser(tree_sitter.Language(tree_sitter_c.language()))
    assert ts_parser.parse(bytes(repaired, "utf8")).root_node.has_error is False

    # Single-sink CWE-134 mode works for standalone fprintf(stderr, user_input)
    single_file = tmp_path / "single_fprintf.c"
    single_file.write_text(
        "#include <stdio.h>\nvoid err(const char *msg) {\n    fprintf(stderr, msg);\n}\n",
        encoding="utf-8",
    )
    single_diff = tmp_path / "single_fprintf.diff"
    single_res = run_apr_engine(
        file_path=str(single_file),
        sink_line=3,
        cwe="CWE-134",
        output_path=str(single_diff),
        skip_dynamic=True,
    )
    assert single_res["success"] is True
    assert 'fprintf(stderr, "%s", msg);' in single_res["patched_code"]


def test_legacy_kr_function_def_modernization(tmp_path):
    import tree_sitter
    import tree_sitter_c

    c_code = """#include <stdio.h>
#include <string.h>

int compute(a, b)
    int a;
    int b;
{
    return a + b;
}

void greet(s) char *s; {
    char buf[16];
    strcpy(buf, s);
}

int modern_ok(int x, int y) {
    return x * y;
}
"""
    findings = scan_vulnerabilities(c_code, file_path="kr_legacy.c")
    kr_findings = [f for f in findings if f["cwe"] == "C23-KR"]
    assert {f["function"] for f in kr_findings} == {"compute", "greet"}
    assert any(f["function"] == "greet" and f["cwe"] == "CWE-120" for f in findings)

    c_file = tmp_path / "kr_legacy.c"
    c_file.write_text(c_code, encoding="utf-8")
    diff_file = tmp_path / "kr_legacy.diff"

    res = run_multi_sink_apr_engine(
        file_path=str(c_file),
        output_path=str(diff_file),
        skip_dynamic=True,
        save_fixed=True,
    )
    assert res["success"] is True
    assert res["verified_count"] == 3
    assert res["skipped_count"] == 0

    repaired = res["patched_code"]
    assert "int compute(int a, int b) {" in repaired
    assert "void greet(char *s) {" in repaired
    assert "if (strlen(s) < 16)" in repaired
    assert "int modern_ok(int x, int y) {" in repaired
    assert scan_vulnerabilities(repaired, file_path="kr_legacy.c") == []

    ts_parser = tree_sitter.Parser(tree_sitter.Language(tree_sitter_c.language()))
    assert ts_parser.parse(bytes(repaired, "utf8")).root_node.has_error is False


def test_legacy_void_main_modernization(tmp_path):
    import tree_sitter
    import tree_sitter_c

    # Case 1: void main() -> int main(void)
    c_empty_params = """#include <stdio.h>

void main() {
    printf("hello\\n");
}
"""
    f1 = scan_vulnerabilities(c_empty_params, file_path="vmain1.c")
    assert len(f1) == 1
    assert f1[0]["cwe"] == "C23-MAIN"
    assert f1[0]["sink_name"] == "void_main"

    p1 = tmp_path / "vmain1.c"
    p1.write_text(c_empty_params, encoding="utf-8")
    r1 = run_multi_sink_apr_engine(file_path=str(p1), output_path=str(tmp_path / "vmain1.diff"), skip_dynamic=True)
    assert r1["success"] is True
    assert r1["verified_count"] == 1
    assert "int main(void) {" in r1["patched_code"]
    assert scan_vulnerabilities(r1["patched_code"], file_path="vmain1.c") == []

    # Case 2: void main(int argc, char **argv) -> int main(int argc, char **argv)
    c_with_params = """void main(int argc, char **argv) {
    (void)argc;
    (void)argv;
}
"""
    p2 = tmp_path / "vmain2.c"
    p2.write_text(c_with_params, encoding="utf-8")
    r2 = run_multi_sink_apr_engine(file_path=str(p2), output_path=str(tmp_path / "vmain2.diff"), skip_dynamic=True)
    assert r2["success"] is True
    assert "int main(int argc, char **argv) {" in r2["patched_code"]

    ts_parser = tree_sitter.Parser(tree_sitter.Language(tree_sitter_c.language()))
    assert ts_parser.parse(bytes(r1["patched_code"], "utf8")).root_node.has_error is False
    assert ts_parser.parse(bytes(r2["patched_code"], "utf8")).root_node.has_error is False

    # Case 3: Valid int main(void) is NOT flagged and left untouched
    valid_main = """#include <stdio.h>

int main(void) {
    printf("ok\\n");
    return 0;
}
"""
    assert scan_vulnerabilities(valid_main, file_path="ok_main.c") == []
    p3 = tmp_path / "ok_main.c"
    p3.write_text(valid_main, encoding="utf-8")
    r3 = run_multi_sink_apr_engine(file_path=str(p3), output_path=str(tmp_path / "ok_main.diff"), skip_dynamic=True)
    assert r3["total_detected"] == 0
    assert r3["patched_code"] == valid_main


def test_auto_standard_header_injection(tmp_path):
    # Case 1: strcpy with zero headers injects <stdio.h> and <string.h>
    no_headers_code = """void copy_no_hdr(const char *src) {
    char buf[16];
    strcpy(buf, src);
}
"""
    f1 = tmp_path / "no_hdr.c"
    f1.write_text(no_headers_code, encoding="utf-8")
    r1 = run_multi_sink_apr_engine(file_path=str(f1), output_path=str(tmp_path / "no_hdr.diff"), skip_dynamic=True)
    assert r1["success"] is True
    assert r1["verified_count"] == 1
    assert "#include <stdio.h>" in r1["patched_code"]
    assert "#include <string.h>" in r1["patched_code"]

    # Case 2: malloc(a * b) with existing #include <stdlib.h> and SIZE_MAX guard needs <stdio.h> & <stdint.h>
    alloc_code = """#include <stdlib.h>

int *alloc_buf(size_t count) {
    size_t cap_hint = SIZE_MAX;
    (void)cap_hint;
    return (int *)malloc(count * sizeof(int));
}
"""
    f2 = tmp_path / "alloc_hdr.c"
    f2.write_text(alloc_code, encoding="utf-8")
    r2 = run_multi_sink_apr_engine(file_path=str(f2), output_path=str(tmp_path / "alloc_hdr.diff"), skip_dynamic=True)
    assert r2["success"] is True
    assert r2["verified_count"] == 1
    assert r2["patched_code"].count("#include <stdlib.h>") == 1
    assert "#include <stdio.h>" in r2["patched_code"]
    assert "#include <stdint.h>" in r2["patched_code"]

    # Case 3: Already-safe file with 0 repairs is left completely unmodified (no header injection)
    safe_no_stdio = """#include <string.h>

void safe_copy(const char *src) {
    char buf[16];
    if (strlen(src) < 16) {
        strcpy(buf, src);
    }
}
"""
    f3 = tmp_path / "safe_no_hdr.c"
    f3.write_text(safe_no_stdio, encoding="utf-8")
    r3 = run_multi_sink_apr_engine(file_path=str(f3), output_path=str(tmp_path / "safe_no_hdr.diff"), skip_dynamic=True)
    assert r3["success"] is True
    assert r3["total_detected"] == 0
    assert r3["verified_count"] == 0
    assert r3["patched_code"] == safe_no_stdio


def test_c_accuracy_benchmark_clears_96_percent():
    from benchmarks.run_c_benchmark import run_accuracy_benchmark

    metrics = run_accuracy_benchmark()
    assert metrics["total"] == 38
    assert metrics["syntax_errors"] == 0
    assert metrics["accuracy"] >= 96.0


def test_interprocedural_single_caller_repair(tmp_path):
    import tree_sitter
    import tree_sitter_c

    code = """#include <stdio.h>
#include <string.h>

void copy_user(char *dst, const char *src) {
    strcpy(dst, src);
}

int main(int argc, char **argv) {
    char buf[48];
    const char *raw = argc > 1 ? argv[1] : "ok";
    copy_user(buf, raw);
    printf("%s\\n", buf);
    return 0;
}
"""
    findings = scan_vulnerabilities(code, file_path="single_caller.c")
    assert len(findings) == 1
    assert findings[0]["function"] == "copy_user"
    assert findings[0]["buffer_var"] == "dst"
    assert findings[0]["buffer_size"] == 48

    c_file = tmp_path / "single_caller.c"
    c_file.write_text(code, encoding="utf-8")
    diff_file = tmp_path / "single_caller.diff"

    res = run_multi_sink_apr_engine(
        file_path=str(c_file),
        output_path=str(diff_file),
        skip_dynamic=True,
        save_fixed=True,
    )
    assert res["success"] is True
    assert res["verified_count"] == 1
    assert res["skipped_count"] == 0
    assert "Z3: PASS" in res["sinks"][0]["verifier_summary"]

    repaired = res["patched_code"]
    assert "if (strlen(src) < 48)" in repaired
    assert "strcpy(dst, src);" in repaired
    assert scan_vulnerabilities(repaired, file_path=str(c_file)) == []
    assert verify_symbolic(str(c_file), repaired)["success"] is True

    parser = tree_sitter.Parser(tree_sitter.Language(tree_sitter_c.language()))
    tree = parser.parse(repaired.encode("utf-8"))
    assert not tree.root_node.has_error


def test_interprocedural_multi_caller_minimum_bound(tmp_path):
    import tree_sitter
    import tree_sitter_c

    code = """#include <stdio.h>

void format_entry(char *out, const char *val) {
    sprintf(out, "%s", val);
}

void caller_large(const char *val) {
    char a[64];
    format_entry(a, val);
}

void caller_small(const char *val) {
    char b[32];
    format_entry(b, val);
}
"""
    findings = scan_vulnerabilities(code, file_path="multi_caller.c")
    assert len(findings) == 1
    assert findings[0]["function"] == "format_entry"
    assert findings[0]["buffer_var"] == "out"
    assert findings[0]["buffer_size"] == 32

    c_file = tmp_path / "multi_caller.c"
    c_file.write_text(code, encoding="utf-8")
    diff_file = tmp_path / "multi_caller.diff"

    res = run_multi_sink_apr_engine(
        file_path=str(c_file),
        output_path=str(diff_file),
        skip_dynamic=True,
        save_fixed=True,
    )
    assert res["success"] is True
    assert res["verified_count"] == 1
    assert res["skipped_count"] == 0

    repaired = res["patched_code"]
    assert 'snprintf(out, 32, "%s", val);' in repaired
    assert scan_vulnerabilities(repaired, file_path=str(c_file)) == []
    assert verify_symbolic(str(c_file), repaired)["success"] is True

    over_bound = repaired.replace("snprintf(out, 32,", "snprintf(out, 64,")
    assert verify_symbolic(str(c_file), over_bound)["success"] is False

    parser = tree_sitter.Parser(tree_sitter.Language(tree_sitter_c.language()))
    tree = parser.parse(repaired.encode("utf-8"))
    assert not tree.root_node.has_error


def test_interprocedural_mixed_unresolved_caller_skipped(tmp_path):
    code = """#include <string.h>

void copy_mixed(char *dst, const char *src) {
    strcpy(dst, src);
}

void caller_bounded(const char *src) {
    char a[64];
    copy_mixed(a, src);
}

void caller_unbounded(char *heap_ptr, const char *src) {
    copy_mixed(heap_ptr, src);
}
"""
    findings = scan_vulnerabilities(code, file_path="mixed_caller.c")
    assert len(findings) == 1
    assert findings[0]["function"] == "copy_mixed"
    assert findings[0]["buffer_var"] == "dst"
    assert findings[0]["buffer_size"] is None

    c_file = tmp_path / "mixed_caller.c"
    c_file.write_text(code, encoding="utf-8")
    diff_file = tmp_path / "mixed_caller.diff"

    res = run_multi_sink_apr_engine(
        file_path=str(c_file),
        output_path=str(diff_file),
        skip_dynamic=True,
        save_fixed=True,
    )
    assert res["verified_count"] == 0
    assert res["skipped_count"] == 1
    assert res["sinks"][0]["status"] == "SKIPPED"
    assert res["patched_code"] == code


def test_2d_array_row_capacity_resolution_and_repair(tmp_path):
    import tree_sitter
    import tree_sitter_c

    code = """#include <stdio.h>
#include <string.h>

#define MAX_ROWS 8
#define ROW_LEN 40

void write_row(int idx, const char *input) {
    char grid[MAX_ROWS][ROW_LEN];
    strcpy(grid[idx], input);
}
"""
    findings = scan_vulnerabilities(code, file_path="grid2d.c")
    assert len(findings) == 1
    assert findings[0]["buffer_var"] == "grid[idx]"
    assert findings[0]["buffer_size"] == 40

    c_file = tmp_path / "grid2d.c"
    c_file.write_text(code, encoding="utf-8")
    diff_file = tmp_path / "grid2d.diff"

    res = run_multi_sink_apr_engine(
        file_path=str(c_file),
        output_path=str(diff_file),
        skip_dynamic=True,
        save_fixed=True,
    )
    assert res["success"] is True
    assert res["verified_count"] == 1
    assert res["skipped_count"] == 0
    assert "Z3: PASS" in res["sinks"][0]["verifier_summary"]

    repaired = res["patched_code"]
    assert "if (strlen(input) < 40)" in repaired
    assert "strcpy(grid[idx], input);" in repaired
    assert scan_vulnerabilities(repaired, file_path=str(c_file)) == []
    assert verify_symbolic(str(c_file), repaired)["success"] is True

    parser = tree_sitter.Parser(tree_sitter.Language(tree_sitter_c.language()))
    assert not parser.parse(repaired.encode("utf-8")).root_node.has_error


def test_cwe170_strncpy_null_terminator_detection_and_repair(tmp_path):
    import tree_sitter
    import tree_sitter_c

    vuln_code = """#include <string.h>

void copy_tag(const char *input) {
    char buf[32];
    strncpy(buf, input, sizeof(buf));
}
"""
    findings = scan_vulnerabilities(vuln_code, file_path="strncpy_vuln.c")
    assert len(findings) == 1
    assert findings[0]["cwe"] == "CWE-170"
    assert findings[0]["sink_name"] == "strncpy"
    assert findings[0]["buffer_size"] == 32

    c_file = tmp_path / "strncpy_vuln.c"
    c_file.write_text(vuln_code, encoding="utf-8")

    # Single-sink mode routing check
    single_res = run_apr_engine(
        file_path=str(c_file),
        sink_line=5,
        cwe="CWE-170",
        output_path=str(tmp_path / "strncpy_single.diff"),
        skip_dynamic=True,
    )
    assert single_res["success"] is True
    assert "strncpy(buf, input, 31);" in single_res["patched_code"]
    assert "buf[31] = '\\0';" in single_res["patched_code"]

    # Full-file multi-sink mode check
    res = run_multi_sink_apr_engine(
        file_path=str(c_file),
        output_path=str(tmp_path / "strncpy_multi.diff"),
        skip_dynamic=True,
        save_fixed=True,
    )
    assert res["success"] is True
    assert res["verified_count"] == 1
    assert "Z3: PASS" in res["sinks"][0]["verifier_summary"]
    repaired = res["patched_code"]
    assert "strncpy(buf, input, 31);" in repaired
    assert "buf[31] = '\\0';" in repaired
    assert scan_vulnerabilities(repaired, file_path=str(c_file)) == []
    assert verify_symbolic(str(c_file), repaired)["success"] is True

    parser = tree_sitter.Parser(tree_sitter.Language(tree_sitter_c.language()))
    assert not parser.parse(repaired.encode("utf-8")).root_node.has_error

    # Already-terminated strncpy must remain untouched
    safe_code = """#include <string.h>

void copy_tag_safe(const char *input) {
    char buf[32];
    strncpy(buf, input, sizeof(buf) - 1);
    buf[sizeof(buf) - 1] = '\\0';
}
"""
    assert scan_vulnerabilities(safe_code, file_path="strncpy_safe.c") == []
    safe_file = tmp_path / "strncpy_safe.c"
    safe_file.write_text(safe_code, encoding="utf-8")
    safe_res = run_multi_sink_apr_engine(
        file_path=str(safe_file),
        output_path=str(tmp_path / "strncpy_safe.diff"),
        skip_dynamic=True,
    )
    assert safe_res["total_detected"] == 0
    assert safe_res["patched_code"] == safe_code


def test_cwe415_double_free_detection_and_repair(tmp_path):
    import tree_sitter
    import tree_sitter_c

    vuln_code = """#include <stdlib.h>

void cleanup_buf(char *p) {
    free(p);
    free(p);
}
"""
    findings = scan_vulnerabilities(vuln_code, file_path="dfree.c")
    assert len(findings) == 1
    assert findings[0]["cwe"] == "CWE-415"
    assert findings[0]["sink_name"] == "free"
    assert findings[0]["line"] == 5

    c_file = tmp_path / "dfree.c"
    c_file.write_text(vuln_code, encoding="utf-8")

    # Single-sink mode routing check
    single_res = run_apr_engine(
        file_path=str(c_file),
        sink_line=5,
        cwe="CWE-415",
        output_path=str(tmp_path / "dfree_single.diff"),
        skip_dynamic=True,
    )
    assert single_res["success"] is True
    assert "if (p != NULL)" in single_res["patched_code"]
    assert "p = NULL;" in single_res["patched_code"]

    # Full-file multi-sink mode check
    res = run_multi_sink_apr_engine(
        file_path=str(c_file),
        output_path=str(tmp_path / "dfree_multi.diff"),
        skip_dynamic=True,
        save_fixed=True,
    )
    assert res["success"] is True
    assert res["verified_count"] == 1
    assert "Z3: PASS" in res["sinks"][0]["verifier_summary"]
    repaired = res["patched_code"]
    assert "if (p != NULL) {" in repaired
    assert "free(p);" in repaired
    assert "p = NULL;" in repaired
    assert scan_vulnerabilities(repaired, file_path=str(c_file)) == []
    assert verify_symbolic(str(c_file), repaired)["success"] is True

    parser = tree_sitter.Parser(tree_sitter.Language(tree_sitter_c.language()))
    assert not parser.parse(repaired.encode("utf-8")).root_node.has_error

    # Single free followed by p = NULL; must remain untouched
    safe_code = """#include <stdlib.h>

void cleanup_safe(char *p) {
    free(p);
    p = NULL;
}
"""
    assert scan_vulnerabilities(safe_code, file_path="dfree_safe.c") == []
    safe_file = tmp_path / "dfree_safe.c"
    safe_file.write_text(safe_code, encoding="utf-8")
    safe_res = run_multi_sink_apr_engine(
        file_path=str(safe_file),
        output_path=str(tmp_path / "dfree_safe.diff"),
        skip_dynamic=True,
    )
    assert safe_res["total_detected"] == 0
    assert safe_res["patched_code"] == safe_code


def test_cwe401_realloc_self_assign_leak_detection_and_repair(tmp_path):
    import tree_sitter
    import tree_sitter_c

    vuln_code = """void grow_buf(char *buf, size_t new_sz) {
    buf = realloc(buf, new_sz);
}
"""
    findings = scan_vulnerabilities(vuln_code, file_path="realloc_leak.c")
    assert len(findings) == 1
    assert findings[0]["cwe"] == "CWE-401"
    assert findings[0]["sink_name"] == "realloc"
    assert findings[0]["line"] == 2

    c_file = tmp_path / "realloc_leak.c"
    c_file.write_text(vuln_code, encoding="utf-8")

    # Single-sink mode routing check (also verifies header injection)
    single_res = run_apr_engine(
        file_path=str(c_file),
        sink_line=2,
        cwe="CWE-401",
        output_path=str(tmp_path / "realloc_single.diff"),
        skip_dynamic=True,
    )
    assert single_res["success"] is True
    assert "void *tmp_realloc_2 = realloc(buf, new_sz);" in single_res["patched_code"]
    assert "#include <stdio.h>" in single_res["patched_code"]
    assert "#include <stdlib.h>" in single_res["patched_code"]

    # Full-file multi-sink mode check
    res = run_multi_sink_apr_engine(
        file_path=str(c_file),
        output_path=str(tmp_path / "realloc_multi.diff"),
        skip_dynamic=True,
        save_fixed=True,
    )
    assert res["success"] is True
    assert res["verified_count"] == 1
    assert "Z3: PASS" in res["sinks"][0]["verifier_summary"]
    repaired = res["patched_code"]
    assert "void *tmp_realloc_2 = realloc(buf, new_sz);" in repaired
    assert "if (tmp_realloc_2 == NULL)" in repaired
    assert "free(buf);" in repaired
    assert "buf = NULL;" in repaired
    assert "buf = tmp_realloc_2;" in repaired
    assert "#include <stdio.h>" in repaired
    assert "#include <stdlib.h>" in repaired
    assert scan_vulnerabilities(repaired, file_path=str(c_file)) == []
    assert verify_symbolic(str(c_file), repaired)["success"] is True

    parser = tree_sitter.Parser(tree_sitter.Language(tree_sitter_c.language()))
    assert not parser.parse(repaired.encode("utf-8")).root_node.has_error


def test_cli_writes_markdown_audit_report(tmp_path):
    code = """#include <stdio.h>
#include <string.h>

void copy_tag(const char *input) {
    char buf[32];
    strncpy(buf, input, sizeof(buf));
}

void cleanup_buf(char *p) {
    free(p);
    free(p);
}
"""
    src_file = tmp_path / "audit_target.c"
    src_file.write_text(code, encoding="utf-8")
    diff_file = tmp_path / "audit_target.diff"
    report_file = tmp_path / "audit_report.md"

    runner = CliRunner()
    res = runner.invoke(
        cli_main,
        [
            "-f", str(src_file),
            "-o", str(diff_file),
            "--report-md", str(report_file),
            "--skip-dynamic",
        ],
        input="n\n",
    )

    assert res.exit_code == 0
    assert "Markdown Audit Report Exported To:" in res.output
    assert report_file.exists()

    md_text = report_file.read_text(encoding="utf-8")
    assert "# CodeProof Security & Modernization Audit Report" in md_text
    assert "## Executive Summary" in md_text
    assert "## Per-Sink Findings & Verification Breakdown" in md_text
    assert "CWE-170" in md_text
    assert "CWE-415" in md_text
    assert "copy_tag" in md_text
    assert "cleanup_buf" in md_text
    assert "Z3 SMT" in md_text
    assert "VERIFIED" in md_text
    assert src_file.read_text(encoding="utf-8") == code


def test_local_header_macro_and_struct_repair_and_z3_verify(tmp_path):
    from verifier.taint_tracer import extract_local_header_context, resolve_buffer_capacity_for_target

    defs_h_code = """#ifndef DEFS_H
#define DEFS_H

#include <stddef.h>
#define HDR_BUF 40
#define HDR_ROWS 4

typedef struct {
    char name[HDR_BUF];
    char tags[HDR_ROWS][HDR_BUF];
} Record;

#endif
"""
    c_code = """#include "defs.h"
#include <string.h>

void set_name(Record *rec, const char *src) {
    strcpy(rec->name, src);
}
"""
    inc_dir = tmp_path / "include"
    inc_dir.mkdir()
    defs_h = inc_dir / "defs.h"
    defs_h.write_text(defs_h_code, encoding="utf-8")

    src_c = tmp_path / "record.c"
    src_c.write_text(c_code, encoding="utf-8")
    diff_file = tmp_path / "record.diff"
    json_file = tmp_path / "record.json"

    # Direct header context extraction + -I resolution check
    hdr_macros, hdr_by_type, hdr_flat = extract_local_header_context(
        c_code,
        file_path=str(src_c),
        include_dirs=[str(inc_dir)],
    )
    assert hdr_macros["HDR_BUF"] == 40
    assert hdr_by_type["Record"]["name"] == 40
    assert hdr_by_type["Record"]["tags[]"] == 40
    assert hdr_flat["name"] == 40

    # resolve_buffer_capacity_for_target resolves header struct field capacity
    assert resolve_buffer_capacity_for_target(
        c_code,
        target_lines=(5, 5),
        file_path=str(src_c),
        include_dirs=[str(inc_dir)],
    ) == 40

    # Full scan + repair + Z3 verify via CLI with -I and --json
    runner = CliRunner()
    cli_res = runner.invoke(
        cli_main,
        [
            "-f", str(src_c),
            "-I", str(inc_dir),
            "-o", str(diff_file),
            "--json", str(json_file),
            "--save-fixed",
            "--skip-dynamic",
        ],
        input="n\n",
    )
    assert cli_res.exit_code == 0, cli_res.output
    repaired_c = tmp_path / "repaired_record.c"
    assert repaired_c.exists()
    repaired_text = repaired_c.read_text(encoding="utf-8")
    assert "if (strlen(src) < 40)" in repaired_text
    assert "strcpy(rec->name, src);" in repaired_text

    # Header and original .c remain completely untouched
    assert defs_h.read_text(encoding="utf-8") == defs_h_code
    assert src_c.read_text(encoding="utf-8") == c_code

    # Verify JSON report records Z3 verification against 40 bytes
    import json
    payload = json.loads(json_file.read_text(encoding="utf-8"))
    assert payload["schema_version"] == "1.1.0"
    assert payload["summary"]["total_detected"] == 1
    assert payload["summary"]["verified_count"] == 1
    assert payload["summary"]["skipped_count"] == 0
    assert payload["summary"]["remaining_findings"] == 0
    assert payload["summary"]["syntax_valid"] is True
    sink = payload["sinks"][0]
    assert sink["function"] == "set_name"
    assert sink["sink"] == "strcpy"
    assert sink["cwe"] == "CWE-120"
    assert sink["status"] == "VERIFIED"
    assert "40" in sink["smt_assertion"]
    assert "Z3: PASS" in sink["verifier_summary"]


def test_cli_dir_batch_scan_out_dir_json_and_report_md(tmp_path):
    import json

    scan_dir = tmp_path / "repo"
    sub_dir = scan_dir / "src"
    build_dir = scan_dir / "build"
    out_dir = tmp_path / "repaired_repo"
    sub_dir.mkdir(parents=True)
    build_dir.mkdir(parents=True)

    vuln_code = """#include <stdio.h>
#include <string.h>

void greet(const char *user) {
    char msg[24];
    strcpy(msg, user);
}
"""
    clean_code = """#include <stdio.h>
#include <string.h>

void safe_greet(const char *user) {
    char msg[24];
    if (strlen(user) < 24) {
        strcpy(msg, user);
    }
}
"""
    ignored_build_code = """#include <string.h>
void ignored_fn(const char *s) {
    char b[8];
    strcpy(b, s);
}
"""
    vuln_file = sub_dir / "vuln.c"
    clean_file = scan_dir / "clean.c"
    ignored_file = build_dir / "ignored.c"
    vuln_file.write_text(vuln_code, encoding="utf-8")
    clean_file.write_text(clean_code, encoding="utf-8")
    ignored_file.write_text(ignored_build_code, encoding="utf-8")

    json_file = tmp_path / "batch.json"
    report_md = tmp_path / "batch_report.md"

    runner = CliRunner()
    res = runner.invoke(
        cli_main,
        [
            "--dir", str(scan_dir),
            "--out-dir", str(out_dir),
            "--json", str(json_file),
            "--report-md", str(report_md),
            "--skip-dynamic",
        ],
    )
    assert res.exit_code == 0, res.output
    assert "Batch Directory Repair Summary" in res.output

    # Mutual exclusivity check (-f and --dir together must fail)
    mut_res = runner.invoke(cli_main, ["-f", str(vuln_file), "--dir", str(scan_dir)])
    assert mut_res.exit_code != 0

    # Originals untouched
    assert vuln_file.read_text(encoding="utf-8") == vuln_code
    assert clean_file.read_text(encoding="utf-8") == clean_code
    assert ignored_file.read_text(encoding="utf-8") == ignored_build_code

    # Repaired file written under --out-dir preserving relative structure; clean/ignored not rewritten
    repaired_vuln = out_dir / "src" / "vuln.c"
    assert repaired_vuln.exists()
    assert "if (strlen(user) < 24)" in repaired_vuln.read_text(encoding="utf-8")
    assert not (out_dir / "clean.c").exists()
    assert not (out_dir / "build" / "ignored.c").exists()

    # Verify JSON counts and per-sink telemetry schema
    payload = json.loads(json_file.read_text(encoding="utf-8"))
    assert payload["schema_version"] == "1.1.0"
    assert payload["mode"] == "dir"
    assert payload["summary"]["files_scanned"] == 2
    assert payload["summary"]["files_repaired"] == 1
    assert payload["summary"]["files_clean"] == 1
    assert payload["summary"]["total_detected"] == 1
    assert payload["summary"]["verified_count"] == 1
    assert payload["summary"]["skipped_count"] == 0
    assert payload["summary"]["remaining_findings"] == 0
    assert payload["summary"]["syntax_valid"] is True

    required_keys = {
        "file", "function", "sink", "cwe",
        "original_line", "working_line", "status",
        "slice_lines", "smt_assertion", "verifier_summary", "patch_preview",
    }
    assert len(payload["sinks"]) == 1
    assert required_keys.issubset(payload["sinks"][0].keys())
    assert payload["sinks"][0]["file"].replace("\\", "/") == "src/vuln.c"
    assert payload["sinks"][0]["status"] == "VERIFIED"

    # Consolidated Markdown audit report written
    md_text = report_md.read_text(encoding="utf-8")
    assert "# CodeProof Multi-File Security & Modernization Audit Report" in md_text
    assert "Files Scanned | 2" in md_text
    assert "src/vuln.c" in md_text.replace("\\", "/")


def test_local_header_cycle_safety(tmp_path):
    from verifier.taint_tracer import extract_local_header_context

    a_h = tmp_path / "a.h"
    b_h = tmp_path / "b.h"
    c_file = tmp_path / "cycle.c"

    a_h.write_text('#include "b.h"\n#define BUF_A (BUF_B + 16)\ntypedef struct { char msg[BUF_A]; } MsgA;\n', encoding="utf-8")
    b_h.write_text('#include "a.h"\n#define BUF_B 16\n', encoding="utf-8")
    c_code = '#include "a.h"\n#include <string.h>\nvoid f(MsgA *m, const char *s) {\n    strcpy(m->msg, s);\n}\n'
    c_file.write_text(c_code, encoding="utf-8")

    hdr_macros, hdr_by_type, hdr_flat = extract_local_header_context(c_code, file_path=str(c_file))
    assert hdr_macros["BUF_B"] == 16
    assert hdr_macros["BUF_A"] == 32
    assert hdr_by_type["MsgA"]["msg"] == 32
    assert hdr_flat["msg"] == 32

    findings = scan_vulnerabilities(c_code, file_path=str(c_file))
    assert len(findings) == 1
    assert findings[0]["buffer_size"] == 32


def test_compile_check_passed_in_json_and_markdown(tmp_path, monkeypatch):
    import json
    import shutil
    import subprocess

    code = """#include <stdio.h>
#include <string.h>

void greet(const char *s) {
    char buf[16];
    strcpy(buf, s);
}
"""
    src_c = tmp_path / "cc_pass.c"
    src_c.write_text(code, encoding="utf-8")
    diff_file = tmp_path / "cc_pass.diff"
    json_file = tmp_path / "cc_pass.json"
    report_md = tmp_path / "cc_pass.md"

    calls = []

    def fake_which(name):
        return "/usr/bin/clang" if name == "clang" else None

    def fake_run(cmd, **kwargs):
        calls.append(cmd)
        # Pre-existing legacy warning on both orig and patched -> 0 new warnings, 0 new errors
        stderr = f"{cmd[-1]}:4:24: warning: unused parameter 'x' [-Wunused-parameter]\n"
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr=stderr)

    monkeypatch.setattr(shutil, "which", fake_which)
    monkeypatch.setattr(subprocess, "run", fake_run)

    runner = CliRunner()
    res = runner.invoke(
        cli_main,
        [
            "-f", str(src_c),
            "-o", str(diff_file),
            "--json", str(json_file),
            "--report-md", str(report_md),
            "--compile-check",
            "--skip-dynamic",
        ],
        input="n\n",
    )
    assert res.exit_code == 0, res.output
    assert len(calls) == 2
    assert "-fsyntax-only" in calls[0]
    assert "-Wall" in calls[0]
    assert "-Wextra" in calls[0]
    assert f"-I" in calls[1]
    assert str(tmp_path) in calls[1]

    payload = json.loads(json_file.read_text(encoding="utf-8"))
    assert payload["success"] is True
    assert payload["compile_status"] == "COMPILE_PASSED"
    assert payload["compiler"] == "/usr/bin/clang"
    assert payload["orig_errors"] == 0
    assert payload["patched_errors"] == 0
    assert payload["new_errors"] == 0
    assert payload["orig_warnings"] == 1
    assert payload["patched_warnings"] == 1
    assert payload["new_warnings"] == 0
    assert payload["summary"]["compile_status"] == "COMPILE_PASSED"
    assert payload["files"][0]["compile_status"] == "COMPILE_PASSED"

    md_text = report_md.read_text(encoding="utf-8")
    assert "COMPILE_PASSED" in md_text
    assert "new: 0" in md_text
    assert src_c.read_text(encoding="utf-8") == code


def test_compile_check_regression_guard_marks_failed(tmp_path, monkeypatch):
    import json
    import shutil
    import subprocess

    code = """#include <stdio.h>
#include <string.h>

void copy_msg(const char *s) {
    char buf[16];
    strcpy(buf, s);
}
"""
    src_c = tmp_path / "cc_fail.c"
    src_c.write_text(code, encoding="utf-8")
    diff_file = tmp_path / "cc_fail.diff"
    json_file = tmp_path / "cc_fail.json"
    report_md = tmp_path / "cc_fail.md"

    run_idx = {"n": 0}

    def fake_which(name):
        return "/usr/bin/clang" if name == "clang" else None

    def fake_run(cmd, **kwargs):
        run_idx["n"] += 1
        if run_idx["n"] == 1:
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
        diag = f"{cmd[-1]}:6:5: error: undeclared identifier 'bad_symbol'\n"
        return subprocess.CompletedProcess(cmd, 1, stdout="", stderr=diag)

    monkeypatch.setattr(shutil, "which", fake_which)
    monkeypatch.setattr(subprocess, "run", fake_run)

    runner = CliRunner()
    res = runner.invoke(
        cli_main,
        [
            "-f", str(src_c),
            "-o", str(diff_file),
            "--json", str(json_file),
            "--report-md", str(report_md),
            "--compile-check",
            "--skip-dynamic",
        ],
        input="n\n",
    )
    assert res.exit_code == 1
    assert "COMPILE_FAILED" in res.output
    assert src_c.read_text(encoding="utf-8") == code

    payload = json.loads(json_file.read_text(encoding="utf-8"))
    assert payload["success"] is False
    assert payload["compile_status"] == "COMPILE_FAILED"
    assert payload["orig_errors"] == 0
    assert payload["patched_errors"] == 1
    assert payload["new_errors"] == 1
    assert "undeclared identifier 'bad_symbol'" in payload["compile_diagnostics"]
    assert payload["summary"]["verified_count"] == 0
    assert payload["sinks"][0]["status"] == "COMPILE_FAILED"

    md_text = report_md.read_text(encoding="utf-8")
    assert "COMPILE_FAILED" in md_text
    assert "## Compiler Syntax Gate Diagnostics" in md_text
    assert "undeclared identifier 'bad_symbol'" in md_text


def test_compile_check_unavailable_when_no_compiler(tmp_path, monkeypatch):
    import json
    import shutil
    from verifier.c_sanitizer import compare_compiler_syntax, run_compiler_syntax_check

    monkeypatch.setattr(shutil, "which", lambda _name: None)

    code = """#include <stdio.h>
#include <string.h>

void f(const char *s) {
    char buf[16];
    strcpy(buf, s);
}
"""
    src_c = tmp_path / "cc_unavail.c"
    src_c.write_text(code, encoding="utf-8")

    single = run_compiler_syntax_check(str(src_c))
    assert single == {
        "status": "UNAVAILABLE",
        "compiler": None,
        "errors": 0,
        "warnings": 0,
        "diagnostics": "",
    }

    cmp_res = compare_compiler_syntax(str(src_c), code)
    assert cmp_res["compile_status"] == "UNAVAILABLE"
    assert cmp_res["compiler"] is None
    assert cmp_res["new_errors"] == 0
    assert cmp_res["new_warnings"] == 0

    json_file = tmp_path / "cc_unavail.json"
    runner = CliRunner()
    res = runner.invoke(
        cli_main,
        [
            "-f", str(src_c),
            "-o", str(tmp_path / "cc_unavail.diff"),
            "--json", str(json_file),
            "--compile-check",
            "--skip-dynamic",
        ],
        input="n\n",
    )
    assert res.exit_code == 0, res.output
    payload = json.loads(json_file.read_text(encoding="utf-8"))
    assert payload["compile_status"] == "UNAVAILABLE"
    assert payload["compiler"] is None


def test_external_c_validation_script_end_to_end(tmp_path, monkeypatch):
    import json
    import shutil
    import subprocess
    from benchmarks.run_external_c_check import main as ext_main

    ext_dir = tmp_path / "external_repo"
    ext_dir.mkdir()
    out_dir = tmp_path / "external_out"
    json_file = tmp_path / "external.json"

    vuln_code = """#include <stdio.h>
#include <string.h>

void copy_user(const char *u) {
    char name[32];
    strcpy(name, u);
}
"""
    safe_code = """#include <stdio.h>
#include <string.h>

void safe_copy(const char *u) {
    char name[32];
    if (strlen(u) < 32) {
        strcpy(name, u);
    }
}
"""
    vuln_file = ext_dir / "vuln.c"
    safe_file = ext_dir / "safe.c"
    vuln_file.write_text(vuln_code, encoding="utf-8")
    safe_file.write_text(safe_code, encoding="utf-8")

    monkeypatch.setattr(shutil, "which", lambda name: "/usr/bin/clang" if name == "clang" else None)
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda cmd, **kwargs: subprocess.CompletedProcess(cmd, 0, stdout="", stderr=""),
    )

    rc = ext_main([
        "--dir", str(ext_dir),
        "--out-dir", str(out_dir),
        "--json", str(json_file),
    ])
    assert rc == 0
    assert vuln_file.read_text(encoding="utf-8") == vuln_code
    assert safe_file.read_text(encoding="utf-8") == safe_code
    assert (out_dir / "vuln.c").exists()
    assert not (out_dir / "safe.c").exists()

    payload = json.loads(json_file.read_text(encoding="utf-8"))
    assert payload["schema_version"] == "1.1.0"
    assert payload["mode"] == "dir"
    assert payload["summary"]["files_scanned"] == 2
    assert payload["summary"]["verified_count"] == 1
    assert payload["summary"]["compile_passed_count"] == 2
    assert payload["summary"]["compile_failed_count"] == 0
    assert payload["summary"]["compile_unavailable_count"] == 0


def test_nested_struct_and_indexed_member_header_repair(tmp_path):
    inc_dir = tmp_path / "include"
    inc_dir.mkdir()
    (inc_dir / "base.h").write_text("#define BASE_LEN 20\n#define PAD 4\n", encoding="utf-8")
    (inc_dir / "types.h").write_text(
        '#include "base.h"\n'
        "#define NAME_LEN ((BASE_LEN * 2) - PAD)\n"
        "#define LABEL_LEN ((BASE_LEN / 2) + 8)\n"
        "typedef struct { char name[NAME_LEN]; } Config;\n"
        "typedef struct { int id; Config cfg; } Context;\n"
        "typedef struct { int k; char label[LABEL_LEN]; } Entry;\n",
        encoding="utf-8",
    )
    c_file = tmp_path / "nested.c"
    c_file.write_text(
        '#include <stdio.h>\n#include <string.h>\n#include "types.h"\n'
        "void f(Context *ctx, const char *s) {\n    strcpy(ctx->cfg.name, s);\n}\n"
        'void g(Entry *tbl, int i, const char *lbl) {\n    sprintf(tbl[i].label, "%s", lbl);\n}\n',
        encoding="utf-8",
    )
    res = run_multi_sink_apr_engine(
        file_path=str(c_file),
        output_path=str(tmp_path / "nested.diff"),
        skip_dynamic=True,
        include_dirs=[str(inc_dir)],
    )
    assert res["success"] is True
    assert res["verified_count"] == 2
    assert res["skipped_count"] == 0
    assert "if (strlen(s) < 36)" in res["patched_code"]
    assert 'snprintf(tbl[i].label, 18, "%s", lbl);' in res["patched_code"]


def test_multidecl_and_explicit_ptr_cast_repair(tmp_path):
    c_file = tmp_path / "multidecl.c"
    c_file.write_text(
        "#include <stdio.h>\n#include <string.h>\n"
        "void copy_cast(const char *src) {\n"
        "    char a[16], b[32];\n"
        "    strcpy((char *)a, src);\n"
        '    sprintf((char *)b, "%s", src);\n'
        "}\n",
        encoding="utf-8",
    )
    res = run_multi_sink_apr_engine(
        file_path=str(c_file),
        output_path=str(tmp_path / "multidecl.diff"),
        skip_dynamic=True,
    )
    assert res["success"] is True
    assert res["verified_count"] == 2
    assert res["skipped_count"] == 0
    assert "if (strlen(src) < 16)" in res["patched_code"]
    assert "strcpy((char *)a, src);" in res["patched_code"]
    assert 'snprintf((char *)b, 32, "%s", src);' in res["patched_code"]


def test_branch_double_free_after_null_check_and_safe_else(tmp_path):
    code = """#include <stdlib.h>

void branch_df(int flag) {
    char *p = (char *)malloc(32);
    if (!p) {
        return;
    }
    if (flag) {
        free(p);
    }
    free(p);
}

void safe_else_free(int flag) {
    char *p = (char *)malloc(32);
    if (!p) {
        return;
    }
    if (flag) {
        free(p);
    } else {
        free(p);
    }
}
"""
    c_file = tmp_path / "branch_df.c"
    c_file.write_text(code, encoding="utf-8")
    findings = scan_vulnerabilities(code, file_path=str(c_file))
    assert len(findings) == 1
    assert findings[0]["function"] == "branch_df"
    assert findings[0]["cwe"] == "CWE-415"

    res = run_multi_sink_apr_engine(
        file_path=str(c_file),
        output_path=str(tmp_path / "branch_df.diff"),
        skip_dynamic=True,
    )
    assert res["success"] is True
    assert res["verified_count"] == 1
    assert "if (p != NULL)" in res["patched_code"]
    assert "p = NULL;" in res["patched_code"]


def test_snprintf_overbound_detection_and_repair(tmp_path):
    code = """#include <stdio.h>

void too_big(const char *s) {
    char small[16];
    snprintf(small, 64, "%s", s);
}

void ok_bound(const char *s) {
    char ok[16];
    snprintf(ok, sizeof(ok), "%s", s);
}
"""
    c_file = tmp_path / "snprintf_bound.c"
    c_file.write_text(code, encoding="utf-8")
    findings = scan_vulnerabilities(code, file_path=str(c_file))
    assert len(findings) == 1
    assert findings[0]["function"] == "too_big"
    assert findings[0]["sink_name"] == "snprintf"

    res = run_multi_sink_apr_engine(
        file_path=str(c_file),
        output_path=str(tmp_path / "snprintf_bound.diff"),
        skip_dynamic=True,
    )
    assert res["success"] is True
    assert res["verified_count"] == 1
    assert 'snprintf(small, 16, "%s", s);' in res["patched_code"]
    assert 'snprintf(ok, sizeof(ok), "%s", s);' in res["patched_code"]


def test_cwe190_signed_operand_negative_check_and_cast(tmp_path):
    c_file = tmp_path / "signed_mul.c"
    c_file.write_text(
        "#include <stdint.h>\n#include <stdlib.h>\n"
        "int *alloc_signed(int count, int elem_sz) {\n"
        "    int *buf = (int *)malloc(count * elem_sz);\n"
        "    return buf;\n"
        "}\n",
        encoding="utf-8",
    )
    res = run_multi_sink_apr_engine(
        file_path=str(c_file),
        output_path=str(tmp_path / "signed_mul.diff"),
        skip_dynamic=True,
    )
    assert res["success"] is True
    assert res["verified_count"] == 1
    assert "count < 0" in res["patched_code"]
    assert "elem_sz < 0" in res["patched_code"]
    assert "(size_t)count > SIZE_MAX / (size_t)elem_sz" in res["patched_code"]


def test_sizeof_ptr_trap_and_comment_string_decoys_untouched(tmp_path):
    trap_code = """#include <string.h>

void unknown_dst(char *dst, const char *src) {
    strcpy(dst, src);
}
"""
    decoy_code = """#include <stdio.h>
#include <string.h>

static void my_strcpy_log(const char *m) { puts(m); }

void decoys(const char *src) {
    char buf[32];
    /* strcpy(buf, src); */
    // sprintf(buf, "%s", src);
    const char *s = "strcpy(buf, src)";
    my_strcpy_log(s);
    if (strlen(src) < sizeof(buf)) {
        strcpy(buf, src);
    }
    snprintf(buf, sizeof(buf), "%s", src);
}
"""
    trap_file = tmp_path / "trap.c"
    decoy_file = tmp_path / "decoy.c"
    trap_file.write_text(trap_code, encoding="utf-8")
    decoy_file.write_text(decoy_code, encoding="utf-8")

    trap_res = run_multi_sink_apr_engine(
        file_path=str(trap_file),
        output_path=str(tmp_path / "trap.diff"),
        skip_dynamic=True,
    )
    assert trap_res["verified_count"] == 0
    assert trap_res["skipped_count"] == 1
    assert "sizeof(dst)" not in trap_res["patched_code"]
    assert trap_res["patched_code"] == trap_code

    decoy_res = run_multi_sink_apr_engine(
        file_path=str(decoy_file),
        output_path=str(tmp_path / "decoy.diff"),
        skip_dynamic=True,
    )
    assert decoy_res["total_detected"] == 0
    assert decoy_res["patched_code"] == decoy_code


def test_cli_c_no_prompt_leaves_original_untouched(tmp_path):
    code = """#include <stdio.h>
#include <string.h>

void greet(const char *user) {
    char buf[16];
    strcpy(buf, user);
}
"""
    src = tmp_path / "no_prompt.c"
    src.write_text(code, encoding="utf-8")
    diff_out = tmp_path / "no_prompt.diff"
    fixed_out = tmp_path / "no_prompt_fixed.c"

    runner = CliRunner()
    res = runner.invoke(
        cli_main,
        [
            "-f", str(src),
            "-o", str(diff_out),
            "--repaired-out", str(fixed_out),
            "--skip-dynamic",
            "--no-prompt",
        ],
    )
    assert res.exit_code == 0, res.output
    assert "Overwrite original file" not in res.output
    assert src.read_text(encoding="utf-8") == code
    assert "if (strlen(user) < 16)" in fixed_out.read_text(encoding="utf-8")
