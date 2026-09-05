# CodeProof 🛡️

**CodeProof** is an end-to-end AST-guided neuro-symbolic Automated Program Repair (APR) and vulnerability remediation CLI framework built in Python.

It combines multi-language AST parsing, NetworkX Program Dependence Graph (PDG) backward slicing, quantized neural LLM patch generation, and multi-tier symbolic verification (AddressSanitizer dynamic execution, Semgrep AST taint analysis, and Z3 SMT boundary invariant theorem proving).

---

## 🏗️ Repository Architecture

```
codeproof/
├── cli/
│   ├── __init__.py
│   └── main.py              # CLI entry point (click + rich formatting)
├── slicer/
│   ├── __init__.py
│   ├── ast_parser.py        # Multi-language AST parsing using tree-sitter & fallback
│   └── pdg_slicer.py        # NetworkX Program Dependence Graph (PDG) backward slicer
├── generator/
│   ├── __init__.py
│   ├── prompt_builder.py    # Structured vulnerability prompt builder
│   └── constrained_gen.py   # Quantized LLM pipeline (Qwen2.5-Coder-7B) with CFG fallback
├── verifier/
│   ├── __init__.py
│   ├── c_sanitizer.py       # Docker Clang AddressSanitizer & UBSan harness
│   ├── taint_tracer.py      # Semgrep AST taint-reachability analysis runner
│   └── smt_prover.py        # Z3 SMT-LIB v2 boundary invariant theorem prover
├── engine.py                # 4-stage closed-loop orchestrator & self-repair loop
├── requirements.txt         # Production dependencies
├── README.md                # Framework documentation
└── tests/
    └── fixtures/
        └── sample_vuln.c    # Vulnerable CWE-120 buffer overflow test fixture
```

---

## ⚙️ Key Features & Pipeline Stages

1. **Stage 1: AST Slicing & Context Isolation (`slicer/`)**
   - Parses source code (C/C++, Java, Python) into AST using `tree-sitter`.
   - Constructs a NetworkX Program Dependence Graph (PDG) modeling data and control dependencies.
   - Computes backward slices starting from `--sink-line` to isolate deterministic context influencing the sink line.

2. **Stage 2: Constrained Neural Generation (`generator/`)**
   - Wraps sliced code context, CWE classification, and verification feedback into a structured prompt.
   - Leverages `Qwen/Qwen2.5-Coder-7B-Instruct` with `bitsandbytes` 4-bit quantization setup.
   - Includes a pure-Python Context-Free Grammar (CFG) logit-masking and regex-validator fallback mechanism.

3. **Stage 3: Multi-Tier Verification Harness (`verifier/`)**
   - **Dynamic**: Runs Clang/GCC with `-fsanitize=address,undefined` inside Docker / host compiler to verify memory safety under overflow payloads.
   - **Static**: Executes `semgrep` AST security rules to confirm taint paths are blocked.
   - **Symbolic**: Translates boundary invariant assertions into Microsoft `z3-solver` expressions to formally prove zero out-of-bounds access.

4. **Stage 4: Closed-Loop Self-Repair (`engine.py`)**
   - Executes up to 2 self-repair iterations. If any verifier fails, diagnostic logs are fed back into prompt memory.
   - Outputs unified Git diffs (`patch.diff`).

---

## 🚀 Installation & Setup

```bash
# Clone repository
git clone https://github.com/Prateek-Bhushan-Tripathi/portfolio.git
cd portfolio

# Install dependencies
pip install -r requirements.txt
```

---

## 💻 CLI Usage

Execute automated program repair against a vulnerable C source file:

```bash
python cli/main.py --file tests/fixtures/sample_vuln.c --sink-line 8 --cwe CWE-120 --output patch.diff
```

### CLI Arguments:
- `--file` / `-f`: Path to vulnerable source file (Required).
- `--sink-line` / `-s`: Line number of the vulnerable sink (Required).
- `--cwe` / `-c`: Target CWE identifier (Default: `CWE-120`).
- `--output` / `-o`: Output path for verified unified git diff (Default: `patch.diff`).

---

## 🧪 Testing & Verification

Run the test suite with `pytest`:

```bash
pytest
```

---

## 📄 License
MIT License
