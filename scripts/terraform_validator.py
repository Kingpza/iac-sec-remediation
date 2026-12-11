#!/usr/bin/env python3
# Nguyễn Tấn Sang: Phát triển bộ quét mở rộng ExtendedAppScanner (Regex) và xác minh sau vá
"""Kiểm tra cú pháp hạ tầng bằng `terraform validate` sau khi áp dụng bản vá."""

from __future__ import annotations

import json
import shutil
import subprocess
from pathlib import Path
from typing import Any, Dict, List, Optional


def find_terraform_dirs(root_dir: Path) -> List[Path]:
    if not root_dir.exists():
        return []
    tf_dirs = sorted({p.parent for p in root_dir.rglob("*.tf") if ".terraform" not in p.parts})
    return tf_dirs


def run_terraform_validate(workspace_dir: str | Path) -> List[Dict[str, Any]]:
    root = Path(workspace_dir)
    tf_dirs = find_terraform_dirs(root)
    if not tf_dirs:
        return [{"directory": str(root), "status": "NO_TF_FILES", "message": "Không tìm thấy tệp .tf trong thư mục sau vá."}]

    tf_bin = shutil.which("terraform")
    results: List[Dict[str, Any]] = []

    for tf_dir in tf_dirs:
        rel_dir = str(tf_dir.relative_to(root)) if tf_dir != root else "."
        if not tf_bin:
            results.append({
                "directory": rel_dir,
                "status": "SKIPPED_NO_TERRAFORM_BIN",
                "message": "Máy cục bộ chưa cài lệnh terraform (bước này chạy đầy đủ trên GitHub Actions).",
            })
            continue

        init_proc = subprocess.run(
            [tf_bin, "init", "-backend=false", "-input=false", "-no-color"],
            cwd=str(tf_dir),
            capture_output=True,
            text=True,
        )
        if init_proc.returncode != 0:
            results.append({
                "directory": rel_dir,
                "status": "INIT_FAILED",
                "message": (init_proc.stderr or init_proc.stdout).strip()[:500],
            })
            continue

        val_proc = subprocess.run(
            [tf_bin, "validate", "-no-color"],
            cwd=str(tf_dir),
            capture_output=True,
            text=True,
        )
        status = "PASSED" if val_proc.returncode == 0 else "FAILED"
        output = (val_proc.stdout or val_proc.stderr).strip()[:500]
        results.append({
            "directory": rel_dir,
            "status": status,
            "message": output,
        })

    return results


def append_validate_to_reports(
    workspace_dir: str | Path,
    md_report_path: Optional[str | Path] = None,
    json_report_path: Optional[str | Path] = None,
) -> List[Dict[str, Any]]:
    results = run_terraform_validate(workspace_dir)

    if md_report_path:
        md_file = Path(md_report_path)
        if md_file.exists():
            lines = [
                "",
                "---",
                "",
                "## Kiểm tra cú pháp hạ tầng sau khi vá (`terraform validate`)",
                "",
                "| Thư mục Terraform | Trạng thái | Chi tiết kiểm tra |",
                "| :--- | :---: | :--- |",
            ]
            for item in results:
                msg = str(item.get("message", "")).replace("\n", " ").replace("|", "\\|")
                lines.append(f"| `{item.get('directory', '.')}` | **{item.get('status')}** | {msg} |")
            md_file.write_text(md_file.read_text(encoding="utf-8") + "\n".join(lines) + "\n", encoding="utf-8")

    if json_report_path:
        json_file = Path(json_report_path)
        if json_file.exists():
            try:
                data = json.loads(json_file.read_text(encoding="utf-8"))
                data["terraform_validate"] = results
                json_file.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
            except Exception:
                pass

    return results


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Chạy terraform validate trên thư mục mã nguồn sau khi vá.")
    parser.add_argument("--workspace", default="reports/llm_patched_preview")
    parser.add_argument("--out-md", default="")
    parser.add_argument("--out-json", default="")
    args = parser.parse_args()
    res = append_validate_to_reports(args.workspace, args.out_md or None, args.out_json or None)
    print(json.dumps(res, ensure_ascii=False, indent=2))
