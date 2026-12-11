#!/usr/bin/env python3
"""
End-to-end LLM Remediation & Re-scan Verification Harness.

1. Scans a source directory with Checkov (+ Gitleaks if installed) + ExtendedAppScanner.
2. Copies the project to an isolated output workspace.
3. Redacts secrets and calls Gemini API per affected file
   to generate patched IaC / app config files.
4. Validates syntax of each patched file before applying it (marking invalid patches
   as NOT_APPLIED instead of letting Checkov skip malformed files).
5. Re-scans the LLM-patched workspace with the same tools and computes the genuine
   LLM Re-scan Pass Rate via pipeline.verify_rescan().
"""

import argparse
import concurrent.futures
import json
import os
import re
import shutil
import subprocess
import sys
from collections import defaultdict
from typing import Any, Dict, List, Optional, Tuple

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)

import pipeline  # noqa: E402

IGNORE_DIRS = {".git", ".terraform", "node_modules", "__pycache__", ".venv"}


def _copy_workspace(src: str, dst: str) -> None:
    if os.path.exists(dst):
        shutil.rmtree(dst)
    shutil.copytree(src, dst, ignore=shutil.ignore_patterns(*IGNORE_DIRS))


def _run_checkov(target_dir: str, out_json: str) -> None:
    cmd = [
        sys.executable,
        "-m",
        "checkov.main",
        "-d",
        ".",
        "--skip-download",
        "--enable-secret-scan-all-files",
        "--skip-path",
        "node_modules",
        "--skip-path",
        ".git",
        "--skip-path",
        ".venv",
        "--skip-path",
        "venv",
        "--skip-path",
        "__pycache__",
        "--skip-path",
        "dist",
        "--skip-path",
        "build",
        "--skip-path",
        ".terraform",
        "--skip-path",
        "target",
        "--quiet",
        "--output",
        "json",
        "--soft-fail",
    ]
    proc = subprocess.run(cmd, cwd=target_dir, capture_output=True, text=True, encoding="utf-8", errors="replace")
    os.makedirs(os.path.dirname(out_json) or ".", exist_ok=True)
    with open(out_json, "w", encoding="utf-8") as f:
        f.write(proc.stdout.strip() or "{}")


def _run_gitleaks(target_dir: str, out_json: str) -> bool:
    gl_bin = pipeline.find_gitleaks_executable()
    if not gl_bin:
        return False
    cmd = [
        gl_bin,
        "detect",
        f"--source={target_dir}",
        "--no-git",
        "--report-format=json",
        f"--report-path={out_json}",
        "--exit-code=0",
    ]
    subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
    return os.path.exists(out_json)


def _extract_json_object(raw_text: str) -> Optional[Dict[str, Any]]:
    cleaned = (raw_text or "").strip()
    if cleaned.startswith("```"):
        lines = cleaned.splitlines()
        if lines and lines[0].startswith("```"):
            lines = lines[1:]
        if lines and lines[-1].strip() == "```":
            lines = lines[:-1]
        cleaned = "\n".join(lines).strip()
    try:
        obj = json.loads(cleaned)
        return obj if isinstance(obj, dict) else None
    except json.JSONDecodeError:
        start = cleaned.find("{")
        end = cleaned.rfind("}")
        if start != -1 and end > start:
            try:
                obj = json.loads(cleaned[start : end + 1])
                return obj if isinstance(obj, dict) else None
            except json.JSONDecodeError:
                return None
        return None


def validate_patched_syntax(rel_path: str, content: str, original_content: str) -> Tuple[bool, str]:
    """Basic structural & syntax validation to prevent malformed or emptied patches."""
    stripped = (content or "").strip()
    if not stripped:
        return False, "Nội dung tệp sau khi vá bị rỗng."

    base = os.path.basename(rel_path).lower()
    ext = os.path.splitext(base)[1]

    if ext == ".json":
        try:
            json.loads(stripped)
        except json.JSONDecodeError as exc:
            return False, f"Tệp JSON lỗi cú pháp sau khi vá: {exc}"
        return True, "OK"

    if ext in (".yaml", ".yml"):
        try:
            import yaml  # type: ignore

            docs = list(yaml.safe_load_all(stripped))
            if not any(d is not None for d in docs):
                return False, "Tệp YAML không chứa document hợp lệ."
        except ImportError:
            if ":" not in stripped:
                return False, "Tệp YAML thiếu cấu trúc key: value."
        except Exception as exc:
            return False, f"Tệp YAML lỗi cú pháp sau khi vá: {exc}"
        return True, "OK"

    if base == "dockerfile" or base.endswith(".dockerfile"):
        if not re.search(r"(?im)^\s*FROM\s+\S+", stripped):
            return False, "Dockerfile sau khi vá bị thiếu chỉ thị FROM."
        return True, "OK"

    if ext == ".tf":
        if stripped.count("{") != stripped.count("}"):
            return False, "Tệp Terraform bị lệch dấu ngoặc nhọn { }."
        orig_resources = re.findall(r'(?m)^\s*resource\s+"([^"]+)"\s+"([^"]+)"', original_content)
        new_resources = re.findall(r'(?m)^\s*resource\s+"([^"]+)"\s+"([^"]+)"', stripped)
        if orig_resources and not new_resources:
            return False, "Tệp Terraform sau khi vá đã xóa toàn bộ block resource."
        return True, "OK"

    if ext == ".py":
        try:
            compile(stripped, rel_path, "exec")
        except SyntaxError as exc:
            return False, f"Tệp Python lỗi cú pháp sau khi vá: {exc}"
        return True, "OK"

    return True, "OK"


def request_llm_file_patch(
    file_path: str,
    sanitized_file_content: str,
    file_findings: List[Dict[str, Any]],
    provider: str,
    credential: str,
    candidate_models: List[str],
) -> Tuple[str, str, Optional[str], Optional[str]]:
    """Call Gemini API to patch all findings in one file."""
    rules_list = "\n".join(
        f"- {f['rule_id']} (line {f['line_start']}): {f.get('rule_name', '')}"
        for f in file_findings
    )
    prompt = (
        "You are a DevSecOps security engineer. Fix ALL listed security misconfigurations "
        "in the following Infrastructure-as-Code or application file while preserving functional intent, "
        "keeping all existing resources, and ensuring valid syntax.\n"
        f"File: {file_path}\n"
        f"Findings to fix:\n{rules_list}\n\n"
        "File content (secrets redacted):\n"
        f"```\n{sanitized_file_content}\n```\n\n"
        "IMPORTANT RULES:\n"
        "- Do NOT delete existing resources just to silence alerts; harden them properly.\n"
        "- Replace hardcoded secrets with environment variables, Terraform variables, or secret references.\n"
        "- Return ONLY a valid JSON object with two keys:\n"
        '  1. "summary": concise Vietnamese explanation of changes made.\n'
        '  2. "patched_content": the complete updated file content ready to save and re-scan.'
    )

    messages = [
        {
            "role": "system",
            "content": (
                "You are a DevSecOps engineer. Always reply with a strict JSON object containing "
                'only "summary" (Vietnamese string) and "patched_content" (full valid file string).'
            ),
        },
        {"role": "user", "content": prompt},
    ]
    raw_text, used_model, status, err_msg = pipeline.call_gemini_native_chat(
        token=credential,
        messages=messages,
        candidate_models=candidate_models,
        response_format={"type": "json_object"},
        temperature=0.1,
        timeout_sec=120,
    )

    if raw_text is None:
        return status, err_msg, None, None

    parsed = _extract_json_object(raw_text)
    if not parsed or "patched_content" not in parsed:
        return "LLM_PARSE_ERROR", "Không phân tích được phản hồi JSON từ mô hình LLM.", None, used_model
    return "LLM_API_SUCCESS", str(parsed.get("summary", "")), str(parsed["patched_content"]), used_model


def run_llm_remediation_verify(
    source_dir: str,
    out_workspace: str,
    repo_id: str,
    out_json: str,
    out_md: str,
    dry_run: bool = False,
    llm_provider: str = "auto",
    model_name: str = "auto",
    before_checkov: str = "",
    before_gitleaks: str = "",
) -> Dict[str, Any]:
    """Run before-scan, LLM file patching into isolated workspace, after-scan, and verify."""
    os.makedirs(os.path.join("reports", "raw"), exist_ok=True)
    src_base = os.path.basename(os.path.abspath(source_dir))
    dst_base = os.path.basename(os.path.abspath(out_workspace))

    before_ckv = os.path.join("reports", "raw", f"_llm_{repo_id}_checkov_before.json")
    before_gl = os.path.join("reports", "raw", f"_llm_{repo_id}_gitleaks_before.json")
    after_ckv = os.path.join("reports", "raw", f"_llm_{repo_id}_checkov_after.json")
    after_gl = os.path.join("reports", "raw", f"_llm_{repo_id}_gitleaks_after.json")

    if before_checkov and os.path.isfile(before_checkov):
        before_ckv = before_checkov
    else:
        _run_checkov(source_dir, before_ckv)

    if before_gitleaks and os.path.isfile(before_gitleaks):
        before_gl = before_gitleaks
        has_gl_before = True
    else:
        has_gl_before = _run_gitleaks(source_dir, before_gl)

    before_findings = pipeline.normalize_findings(
        before_ckv,
        before_gl if has_gl_before else None,
        repo_id=repo_id,
        strip_prefixes=[os.path.abspath(source_dir), src_base],
    )
    seen_before = {(f["repo_id"], f["file_path"], f["rule_id"], f["line_start"]) for f in before_findings}
    ext_before, ext_scanned_files = pipeline.scan_extended_files(source_dir, repo_id=repo_id, seen_keys=seen_before)
    before_findings.extend(ext_before)

    _copy_workspace(source_dir, out_workspace)

    effective_provider = "none" if dry_run else llm_provider
    provider, credential = pipeline.resolve_llm_provider(effective_provider)
    candidate_models: List[str] = []
    if credential and provider == "gemini":
        candidate_models = pipeline.get_gemini_candidate_models(model_name)
        print(f"[THONG BAO] Su dung Gemini API | Thu tu model: {', '.join(candidate_models[:5])}")
    else:
        print("[THONG BAO] Chua co GEMINI_API_KEY (hoac dang --dry-run); bo qua buoc goi LLM.")

    by_file: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for f in before_findings:
        by_file[f["file_path"]].append(f)

    patched_files = 0
    syntax_rejected_files = 0
    active_model_used: Optional[str] = None

    file_jobs: List[Tuple[str, List[Dict[str, Any]], str, str, str]] = []
    for rel_path, file_findings in by_file.items():
        abs_file = os.path.join(out_workspace, rel_path)
        if not os.path.isfile(abs_file):
            continue
        with open(abs_file, "r", encoding="utf-8", errors="replace") as fp:
            raw_content = fp.read()
        sanitized_content = pipeline.redact_sensitive_data(raw_content)
        file_jobs.append((rel_path, file_findings, abs_file, raw_content, sanitized_content))

    patch_results: Dict[str, Tuple[str, str, Optional[str], Optional[str]]] = {}
    if not credential or provider == "none":
        for rel_path, *_ in file_jobs:
            patch_results[rel_path] = (
                "SKIPPED_NO_API_KEY",
                "Chưa thiết lập GEMINI_API_KEY (hoặc đang chạy --dry-run).",
                None,
                None,
            )
    elif file_jobs:
        def _patch_one(job: Tuple[str, List[Dict[str, Any]], str, str, str]) -> Tuple[str, Tuple[str, str, Optional[str], Optional[str]]]:
            r_path, f_findings, _, _, s_content = job
            return r_path, request_llm_file_patch(
                r_path, s_content, f_findings, provider, credential, candidate_models
            )

        with concurrent.futures.ThreadPoolExecutor(max_workers=min(2, len(file_jobs))) as pool:
            for r_path, res in pool.map(_patch_one, file_jobs):
                patch_results[r_path] = res

    for rel_path, file_findings, abs_file, raw_content, _ in file_jobs:
        status, summary, patched_content, used_model = patch_results[rel_path]
        if used_model:
            active_model_used = used_model

        patch_applied = False
        if patched_content is not None:
            is_valid, reason = validate_patched_syntax(rel_path, patched_content, raw_content)
            if is_valid:
                with open(abs_file, "w", encoding="utf-8") as fp:
                    fp.write(patched_content)
                patched_files += 1
                patch_applied = True
                print(f"[DA VA] [{rel_path}] Provider: {provider} | Model: {used_model}")
            else:
                syntax_rejected_files += 1
                status = "LLM_SYNTAX_INVALID"
                summary = f"Từ chối bản vá do không hợp lệ cú pháp ({reason}). Giữ nguyên bản sao ban đầu."
                print(f"[TU CHOI BAN VA] [{rel_path}] {reason}")
        elif status.startswith("LLM_"):
            print(f"[CANH BAO] [{rel_path}] {summary}")

        for item in file_findings:
            item["patch_applied"] = patch_applied
            item["remediation"] = {
                "status": status,
                "provider": provider,
                "model": used_model or "",
                "suggestion": summary,
            }

    if patched_files > 0:
        _run_checkov(out_workspace, after_ckv)
        has_gl_after = _run_gitleaks(out_workspace, after_gl)
        after_findings = pipeline.normalize_findings(
            after_ckv,
            after_gl if has_gl_after else None,
            repo_id=repo_id,
            strip_prefixes=[os.path.abspath(out_workspace), dst_base, src_base],
        )
        seen_after = {(f["repo_id"], f["file_path"], f["rule_id"], f["line_start"]) for f in after_findings}
        ext_after, _ = pipeline.scan_extended_files(out_workspace, repo_id=repo_id, seen_keys=seen_after)
        after_findings.extend(ext_after)
    else:
        after_findings = None

    metrics, remaining = pipeline.verify_rescan(before_findings, after_findings, repo_id=repo_id)
    metrics["patched_files_count"] = patched_files
    metrics["syntax_rejected_files_count"] = syntax_rejected_files
    metrics["project_name"] = src_base or repo_id
    metrics["tool_metadata"] = pipeline.collect_tool_metadata(
        before_ckv, llm_provider="none" if dry_run else llm_provider
    )
    if not dry_run and credential and provider != "none":
        chosen_model = active_model_used or (candidate_models[0] if candidate_models else model_name)
        metrics["tool_metadata"]["llm_provider"] = "gemini"
        metrics["tool_metadata"]["llm_model"] = f"Gemini API ({chosen_model})"
    metrics["scan_scope"] = pipeline.summarize_scan_scope(
        before_ckv,
        source_dir=source_dir,
        extended_files_scanned=ext_scanned_files,
    )

    os.makedirs(os.path.dirname(out_json) or ".", exist_ok=True)
    with open(out_json, "w", encoding="utf-8") as f:
        json.dump({"summary_metrics": metrics, "findings": before_findings}, f, ensure_ascii=False, indent=2)

    pipeline.export_markdown_summary(before_findings, metrics, remaining, out_md)
    return metrics


def main() -> None:
    parser = argparse.ArgumentParser(description="Apply LLM remediation patches and verify via re-scan")
    parser.add_argument("--source", required=True, help="Source IaC directory")
    parser.add_argument("--out-workspace", default="reports/llm_patched_preview", help="Isolated patched copy")
    parser.add_argument("--repo-id", default="PROJECT_LLM")
    parser.add_argument("--out-json", default="reports/llm_verification_report.json")
    parser.add_argument("--out-md", default="reports/LLM_VERIFICATION_REPORT.md")
    parser.add_argument(
        "--llm-provider",
        choices=["auto", "gemini", "none"],
        default="auto",
        help="LLM provider: auto / gemini or none",
    )
    parser.add_argument(
        "--model",
        default=os.getenv("GEMINI_MODEL") or os.getenv("LLM_MODEL") or "auto",
        help="Gemini model name (e.g., gemini-2.5-flash-lite) or 'auto'",
    )
    parser.add_argument("--dry-run", action="store_true", help="Skip live LLM API call")
    parser.add_argument("--before-checkov", default="", help="Optional pre-computed Checkov JSON for source")
    parser.add_argument("--before-gitleaks", default="", help="Optional pre-computed Gitleaks JSON for source")
    args = parser.parse_args()

    metrics = run_llm_remediation_verify(
        source_dir=args.source,
        out_workspace=args.out_workspace,
        repo_id=args.repo_id,
        out_json=args.out_json,
        out_md=args.out_md,
        dry_run=args.dry_run,
        llm_provider=args.llm_provider,
        model_name=args.model,
        before_checkov=args.before_checkov,
        before_gitleaks=args.before_gitleaks,
    )
    pass_text = (
        f"{metrics['rescan_pass_rate_percent']}%"
        if metrics.get("rescan_pass_rate_percent") is not None
        else "Chưa có (chưa vá tệp nào)"
    )
    print(
        f"[HOAN TAT] [{args.repo_id}] Tổng lỗi phát hiện: {metrics['total_before']} | "
        f"Số tệp đã vá: {metrics['patched_files_count']} | "
        f"Tỷ lệ vượt quét lại: {pass_text}"
    )


if __name__ == "__main__":
    main()


# --- Tích hợp kiểm tra cú pháp terraform validate sau khi áp dụng bản vá ---
import atexit as _tf_atexit
import sys as _tf_sys


def _post_remediate_terraform_validate() -> None:
    if any(flag in _tf_sys.argv for flag in ("-h", "--help")):
        return
    workspace = "reports/llm_patched_preview"
    out_md = "reports/LLM_VERIFICATION_REPORT.md"
    out_json = "reports/llm_verification_report.json"
    for idx, arg in enumerate(_tf_sys.argv):
        if arg == "--out-workspace" and idx + 1 < len(_tf_sys.argv):
            workspace = _tf_sys.argv[idx + 1]
        elif arg == "--out-md" and idx + 1 < len(_tf_sys.argv):
            out_md = _tf_sys.argv[idx + 1]
        elif arg == "--out-json" and idx + 1 < len(_tf_sys.argv):
            out_json = _tf_sys.argv[idx + 1]
    try:
        from terraform_validator import append_validate_to_reports
        res = append_validate_to_reports(workspace, out_md, out_json)
        print("[Terraform Validate]", res)
    except Exception as exc:
        print(f"[Terraform Validate] Bỏ qua kiểm tra bổ sung: {exc}")


_tf_atexit.register(_post_remediate_terraform_validate)
