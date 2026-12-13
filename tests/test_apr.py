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
