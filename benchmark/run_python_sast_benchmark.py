#!/usr/bin/env python3
"""
Reproducible Python SAST Benchmark: YASA vs Semgrep OSS vs Bandit
Measures Recall, Precision, False-Positive Rate, Inter-Procedural Taint Tracking,
Real CVE Detection, Wall-Clock Time, and Peak RSS Memory.
"""
import json
import os
import resource
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

HOME = Path.home()
BENCH_DIR = HOME / "yasa_sast_bench"
CORPUS_DIR = BENCH_DIR / "corpus_precision"
OUT_DIR = BENCH_DIR / "results"
NODE = str(HOME / ".local/node/bin/node")
SEMGREP = str(HOME / ".local/bin/semgrep")
BANDIT = str(HOME / ".local/bin/bandit")

YASA_MAIN = HOME / "YASA-Engine-main"
YASA_FIX62 = HOME / "YASA-Engine-fix62"
YASA_STREAMLIT = HOME / "YASA-Engine"
YASA_LANGCHAIN = HOME / "YASA-Engine-langchain"
YASA_SQLI = HOME / "YASA-Engine-c63-sqli"
YASA_CMDI = HOME / "YASA-Engine-c63-cmdi"
YASA_SSRF = HOME / "YASA-Engine-c63-ssrf"
YASA_CODEEXEC = HOME / "YASA-Engine-c63-codeexec"
YASA_NOSQL = HOME / "YASA-Engine-c63-nosql-ldap"

# Each case: (filename, code, tp_lines, tn_lines, yasa_enhanced_repo_and_pack)
PRECISION_CASES = [
    (
        "01_interproc_cmdi.py",
        """import os
from fastapi import FastAPI
app = FastAPI()

def step_one(raw):
    return "--flag " + raw

def step_two(arg):
    os.system("echo " + arg)

@app.get("/interproc")
def route_interproc(user_arg: str):
    prepared = step_one(user_arg)
    step_two(prepared)
    os.system("date")
""",
        [9],
        [15],
        (YASA_CMDI, "taint-flow-python-cmdi"),
    ),
    (
        "02_sqli_param_vs_fmt.py",
        """import sqlite3
from fastapi import FastAPI
app = FastAPI()

@app.get("/user")
def get_user(uid: str):
    conn = sqlite3.connect(":memory:")
    cur = conn.cursor()
    cur.execute(f"SELECT * FROM users WHERE id = '{uid}'")
    cur.execute("SELECT * FROM users WHERE id = ?", (uid,))
""",
        [9],
        [10],
        (YASA_SQLI, "taint-flow-python-sqli"),
    ),
    (
        "03_cmdi_shell_flag.py",
        """import shlex
import subprocess
from fastapi import FastAPI
app = FastAPI()

@app.post("/exec")
def run_cmd(user_arg: str):
    subprocess.run(f"echo {user_arg}", shell=True)
    subprocess.run(["/bin/bash", "-c", f"ls {user_arg}"])
    subprocess.run(["git", "show", user_arg])
    subprocess.run("echo " + shlex.quote(user_arg), shell=True)
""",
        [8, 9],
        [10, 11],
        (YASA_CMDI, "taint-flow-python-cmdi"),
    ),
    (
        "04_ssrf_url_vs_params.py",
        """import requests
import httpx
from urllib.parse import urlparse
from fastapi import FastAPI
app = FastAPI()
ALLOWED_HOSTS = {"api.github.com"}

@app.get("/fetch")
def fetch(target_url: str, q: str):
    requests.get(target_url)
    client = httpx.Client()
    client.get(target_url)
    requests.get("https://api.example.com/search", params={"q": q})

@app.get("/fetch-safe")
def fetch_safe(target_url: str):
    parsed = urlparse(target_url)
    if parsed.hostname not in ALLOWED_HOSTS:
        raise ValueError("blocked")
    return requests.get(target_url)
""",
        [10, 12],
        [13, 20],
        (YASA_SSRF, "taint-flow-python-ssrf"),
    ),
    (
        "05_code_exec_vs_decoy.py",
        """import ast
import importlib
import re
from fastapi import FastAPI
app = FastAPI()

class TorchModel:
    def eval(self, x=None):
        return x

@app.post("/eval")
def do_eval(expr: str, mod: str, pat: str):
    eval(expr)
    importlib.import_module(mod)
    ast.literal_eval(expr)
    re.compile(pat)
    m = TorchModel()
    m.eval(expr)
""",
        [13, 14],
        [15, 16, 18],
        (YASA_CODEEXEC, "taint-flow-python-code-exec"),
    ),
    (
        "06_nosql_ldap.py",
        """import pymongo
import ldap3
from bson import ObjectId
from ldap3.utils.conv import escape_filter_chars
from fastapi import FastAPI
app = FastAPI()

@app.post("/dir")
def query_dir(raw_filter: dict, uid: str, uname: str):
    client = pymongo.MongoClient("mongodb://localhost:27017")
    users = client["app"]["users"]
    users.find(raw_filter)
    users.find_one({"_id": ObjectId(uid)})
    c3 = ldap3.Connection("ldap://localhost")
    c3.search("dc=example,dc=com", f"(uid={uname})")
    c3.search("dc=example,dc=com", f"(uid={escape_filter_chars(uname)})")
    "hello".find(uname)
""",
        [12, 15],
        [13, 16, 17],
        (YASA_NOSQL, "taint-flow-python-nosql-ldap"),
    ),
    (
        "07_streamlit_xss.py",
        """import streamlit as st

user_bio = st.text_input("Bio")
st.markdown(user_bio, unsafe_allow_html=True)
st.markdown(user_bio)
""",
        [4],
        [5],
        (YASA_STREAMLIT, "taint-flow-python-streamlit"),
    ),
    (
        "08_langchain_lcel.py",
        """import os
from fastapi import FastAPI
from langchain_core.runnables import RunnableLambda
from langchain_core.prompts import PromptTemplate
app = FastAPI()

def wrap_cmd(x):
    return "echo " + x

def exec_cmd(cmd):
    os.system(cmd)

@app.post("/agent")
def run_agent(prompt: str):
    chain = RunnableLambda(wrap_cmd) | RunnableLambda(exec_cmd)
    chain.invoke(prompt)
    PromptTemplate.from_template("Hello {name}").format(name=prompt)
""",
        [11],
        [17],
        (YASA_LANGCHAIN, "taint-flow-python-langchain"),
    ),
    (
        "09_openwebui_filename_collision.py",
        """from fastapi import FastAPI
app = FastAPI()

@app.get("/download")
def download(filename: str):
    path = "/data/uploads/" + filename
    with open(path, "rb") as f:
        return f.read()

@app.get("/health")
def health():
    with open("/etc/hostname", "r") as f:
        return f.read()
""",
        [7],
        [12],
        (YASA_FIX62, "taint-flow-python-default"),
    ),
]


def run_cmd_timed(cmd, cwd=None, timeout=180):
    t0 = time.perf_counter()
    # Use /usr/bin/time if available? Measure with subprocess wait4 rusage for child peak RSS!
    proc = subprocess.Popen(
        cmd,
        cwd=cwd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        out, err = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        proc.kill()
        out, err = proc.communicate()
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    return proc.returncode, out, err, elapsed_ms


def run_with_gnu_time(cmd, cwd=None, timeout=60):
    """Run command wrapped in /usr/bin/time -v to get accurate child Max RSS (KB) & elapsed ms."""
    has_time = os.path.exists("/usr/bin/time")
    t0 = time.perf_counter()
    wrapped = ["/usr/bin/time", "-v"] + cmd if has_time else cmd
    try:
        proc = subprocess.run(
            wrapped,
            cwd=cwd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=timeout,
        )
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        rss_kb = 0
        for line in proc.stderr.splitlines():
            if "Maximum resident set size" in line:
                try:
                    rss_kb = int(line.split(":")[-1].strip())
                except ValueError:
                    pass
        return proc.returncode, proc.stdout, proc.stderr, elapsed_ms, rss_kb / 1024.0, False
    except subprocess.TimeoutExpired:
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        return -1, "", "", elapsed_ms, 0.0, True


def run_yasa_on_dir(repo_dir: Path, src_dir: Path, pack_id: str, use_rule_config=False, timeout=60):
    out_dir = Path(tempfile.mkdtemp(prefix="yasa_bench_out_"))
    try:
        cmd = [
            NODE,
            "-r",
            "tsx/cjs",
            str(repo_dir / "src/main.ts"),
            "--sourcePath",
            str(src_dir),
            "--language",
            "python",
            "--checkerPackIds",
            pack_id,
            "--report",
            str(out_dir),
            "--uastSDKPath",
            str(repo_dir / "deps"),
        ]
        if use_rule_config:
            cmd += ["--ruleConfigFile", str(repo_dir / "resource/example-rule-config/rule_config_python.json")]
        rc, out, err, ms, rss_mb, timed_out = run_with_gnu_time(cmd, cwd=str(repo_dir), timeout=timeout)
        sarif_path = out_dir / "report.sarif"
        hits = []
        if sarif_path.exists():
            data = json.loads(sarif_path.read_text(encoding="utf-8"))
            for r in data.get("runs", [{}])[0].get("results", []):
                loc = r.get("locations", [{}])[0].get("physicalLocation", {})
                uri = loc.get("artifactLocation", {}).get("uri", "")
                line = loc.get("region", {}).get("startLine", 0)
                rule = r.get("ruleId", "")
                hits.append((Path(uri).name, line, rule))
        return hits, ms, rss_mb, timed_out
    finally:
        shutil.rmtree(out_dir, ignore_errors=True)


def run_bandit_on_dir(src_dir: Path, timeout=60):
    cmd = [BANDIT, "-r", str(src_dir), "-f", "json", "-q"]
    rc, out, err, ms, rss_mb, timed_out = run_with_gnu_time(cmd, timeout=timeout)
    hits = []
    try:
        data = json.loads(out)
        for r in data.get("results", []):
            hits.append((Path(r["filename"]).name, r["line_number"], r["test_id"]))
    except Exception:
        pass
    return hits, ms, rss_mb, timed_out


def run_semgrep_on_dir(src_dir: Path, timeout=60):
    cmd = [
        SEMGREP,
        "scan",
        "--config",
        "p/python",
        "--config",
        "p/security-audit",
        "--metrics=off",
        "--quiet",
        "--json",
        str(src_dir),
    ]
    rc, out, err, ms, rss_mb, timed_out = run_with_gnu_time(cmd, timeout=timeout)
    hits = []
    try:
        data = json.loads(out)
        for r in data.get("results", []):
            hits.append((Path(r["path"]).name, r["start"]["line"], r["check_id"]))
    except Exception:
        pass
    return hits, ms, rss_mb, timed_out


def evaluate_hits(hits, tp_lines, tn_lines, fname):
    # Match within +-1 line tolerance only for multi-line statements, exact preferred
    file_lines = {line for (f, line, _) in hits if f == fname}
    tp_hit = sum(1 for l in tp_lines if l in file_lines)
    fp_hit = sum(1 for l in tn_lines if l in file_lines)
    return tp_hit, len(tp_lines), fp_hit, len(tn_lines), sorted(file_lines)


def main():
    if BENCH_DIR.exists():
        shutil.rmtree(BENCH_DIR)
    CORPUS_DIR.mkdir(parents=True, exist_ok=True)
    OUT_DIR.mkdir(parents=True, exist_ok=True)

    for fname, code, _, _, _ in PRECISION_CASES:
        (CORPUS_DIR / fname).write_text(code, encoding="utf-8")

    print("=== RUNNING SUITE 1: PRECISION & INTER-PROCEDURAL MATRIX ===", flush=True)
    bandit_hits, bandit_ms, bandit_rss, _ = run_bandit_on_dir(CORPUS_DIR)
    semgrep_hits, semgrep_ms, semgrep_rss, _ = run_semgrep_on_dir(CORPUS_DIR)
    yasa_base_hits, yasa_base_ms, yasa_base_rss, _ = run_yasa_on_dir(
        YASA_MAIN, CORPUS_DIR, "taint-flow-python-default", use_rule_config=True
    )

    # For YASA Enhanced, run each isolated file with its corresponding checker/framework pack
    yasa_enh_hits = []
    yasa_enh_ms = 0.0
    yasa_enh_rss = 0.0
    for fname, code, _, _, (repo_dir, pack_id) in PRECISION_CASES:
        single_dir = Path(tempfile.mkdtemp(prefix="yasa_single_"))
        try:
            (single_dir / fname).write_text(code, encoding="utf-8")
            use_rc = pack_id == "taint-flow-python-default"
            h, ms, rss, _ = run_yasa_on_dir(repo_dir, single_dir, pack_id, use_rule_config=use_rc)
            yasa_enh_hits.extend(h)
            yasa_enh_ms += ms
            yasa_enh_rss = max(yasa_enh_rss, rss)
        finally:
            shutil.rmtree(single_dir, ignore_errors=True)

    suite1_summary = {}
    for tool_name, hits, ms, rss in [
        ("Bandit 1.9.4", bandit_hits, bandit_ms, bandit_rss),
        ("Semgrep OSS 1.190.0", semgrep_hits, semgrep_ms, semgrep_rss),
        ("YASA Mainline (eb812a9)", yasa_base_hits, yasa_base_ms, yasa_base_rss),
        ("YASA + PRs (Context-Aware)", yasa_enh_hits, yasa_enh_ms, yasa_enh_rss),
    ]:
        total_tp = total_tp_exp = total_fp = total_tn_exp = 0
        per_file = {}
        for fname, _, tp_l, tn_l, _ in PRECISION_CASES:
            tp, tpe, fp, tne, lines = evaluate_hits(hits, tp_l, tn_l, fname)
            total_tp += tp
            total_tp_exp += tpe
            total_fp += fp
            total_tn_exp += tne
            per_file[fname] = {
                "tp": f"{tp}/{tpe}",
                "fp": f"{fp}/{tne}",
                "detected_lines": lines,
            }
        prec = (total_tp / (total_tp + total_fp)) if (total_tp + total_fp) > 0 else 0.0
        rec = total_tp / total_tp_exp if total_tp_exp > 0 else 0.0
        f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) > 0 else 0.0
        suite1_summary[tool_name] = {
            "tp": total_tp,
            "tp_expected": total_tp_exp,
            "fp": total_fp,
            "tn_expected": total_tn_exp,
            "precision": round(prec * 100, 1),
            "recall": round(rec * 100, 1),
            "f1": round(f1 * 100, 1),
            "time_ms": round(ms, 1),
            "peak_rss_mb": round(rss, 1),
            "per_file": per_file,
        }

    print("=== RUNNING SUITE 2: REAL-WORLD REPO PERFORMANCE & CVE COMPARISON ===", flush=True)
    real_targets = [
        ("Open WebUI (CVE-2024-6707, 26 files)", HOME / "nday_bench/CVE-2024-6707_openwebui", "main.py", 448),
        ("Ray (CVE-2023-6019, 24 files)", HOME / "nday_bench/CVE-2023-6019_ray", None, None),
        ("LangChain streamlit-agent (14 files)", HOME / "langchain_bench/streamlit-agent", None, None),
        ("LangChain chat-langchain/src (12 files)", HOME / "langchain_bench/chat-langchain/src", None, None),
        ("Kohya_ss (CVE-2024-32022, 42 files, 45s cap)", HOME / "nday_bench/CVE-2024-32022_kohyass", None, None),
    ]
    suite2_summary = []
    for label, target_dir, cve_file, cve_line in real_targets:
        if not target_dir.exists():
            continue
        print(f"  -> scanning {label}", flush=True)
        py_count = sum(1 for _ in target_dir.rglob("*.py"))
        b_hits, b_ms, b_rss, b_to = run_bandit_on_dir(target_dir, timeout=45)
        s_hits, s_ms, s_rss, s_to = run_semgrep_on_dir(target_dir, timeout=45)
        ym_hits, ym_ms, ym_rss, ym_to = run_yasa_on_dir(
            YASA_MAIN, target_dir, "taint-flow-python-default", use_rule_config=True, timeout=45
        )
        yf_hits, yf_ms, yf_rss, yf_to = run_yasa_on_dir(
            YASA_FIX62, target_dir, "taint-flow-python-default", use_rule_config=True, timeout=45
        )

        def check_cve(hits_list):
            if not cve_file:
                return "N/A"
            return any(f == cve_file and abs(l - cve_line) <= 2 for (f, l, _) in hits_list)

        suite2_summary.append(
            {
                "target": label,
                "py_files": py_count,
                "bandit": {
                    "findings": len(b_hits),
                    "time_ms": round(b_ms, 1),
                    "rss_mb": round(b_rss, 1),
                    "timed_out": b_to,
                    "cve_hit": check_cve(b_hits),
                },
                "semgrep": {
                    "findings": len(s_hits),
                    "time_ms": round(s_ms, 1),
                    "rss_mb": round(s_rss, 1),
                    "timed_out": s_to,
                    "cve_hit": check_cve(s_hits),
                },
                "yasa_main": {
                    "findings": len(ym_hits),
                    "time_ms": round(ym_ms, 1),
                    "rss_mb": round(ym_rss, 1),
                    "timed_out": ym_to,
                    "cve_hit": check_cve(ym_hits),
                },
                "yasa_fix62": {
                    "findings": len(yf_hits),
                    "time_ms": round(yf_ms, 1),
                    "rss_mb": round(yf_rss, 1),
                    "timed_out": yf_to,
                    "cve_hit": check_cve(yf_hits),
                },
            }
        )

    full_results = {"suite1_precision": suite1_summary, "suite2_real_repos": suite2_summary}
    out_file = OUT_DIR / "benchmark_results.json"
    out_file.write_text(json.dumps(full_results, indent=2, ensure_ascii=False), encoding="utf-8")
    print(json.dumps(full_results, indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
