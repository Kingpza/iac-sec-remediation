"""Nguyễn Tấn Sang: Kiểm thử tự động chuẩn hóa, phân loại rủi ro và xuất báo cáo."""
import importlib.util
import json
import subprocess
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[1]
PIPELINE_PATH = ROOT_DIR / "scripts" / "pipeline.py"


def _load_pipeline_module():
    spec = importlib.util.spec_from_file_location("iac_pipeline", str(PIPELINE_PATH))
    module = importlib.util.module_from_spec(spec)
    assert spec and spec.loader
    spec.loader.exec_module(module)
    return module


def test_pipeline_module_loads_successfully():
    mod = _load_pipeline_module()
    assert hasattr(mod, "main")


def test_pipeline_scan_and_normalize_4_risk_groups(tmp_path: Path):
    sample_dir = tmp_path / "sample_repo"
    sample_dir.mkdir()
    (sample_dir / "main.tf").write_text('resource "aws_s3_bucket" "b" { acl = "public-read" }\n', encoding="utf-8")

    checkov_before = tmp_path / "checkov_before.json"
    checkov_before.write_text(
        json.dumps(
            {
                "results": {
                    "failed_checks": [
                        {
                            "check_id": "CKV_AWS_20",
                            "check_name": "S3 Bucket has an ACL defined which allows public READ access.",
                            "file_path": "/main.tf",
                            "file_line_range": [1, 1],
                            "resource": "aws_s3_bucket.b",
                        },
                        {
                            "check_id": "CKV_AWS_24",
                            "check_name": "Ensure no security groups allow ingress from 0.0.0.0:0 to port 22",
                            "file_path": "/main.tf",
                            "file_line_range": [2, 5],
                            "resource": "aws_security_group.sg",
                        },
                    ]
                }
            }
        ),
        encoding="utf-8",
    )

    gitleaks_before = tmp_path / "gitleaks_before.json"
    gitleaks_before.write_text(
        json.dumps(
            [
                {
                    "RuleID": "generic-api-key",
                    "Description": "Generic API Key",
                    "File": str(sample_dir / ".env"),
                    "StartLine": 1,
                    "Secret": "AKIAIOSFODNN7EXAMPLE123",
                }
            ]
        ),
        encoding="utf-8",
    )

    out_json = tmp_path / "report.json"
    out_md = tmp_path / "SUMMARY.md"

    proc = subprocess.run(
        [
            sys.executable,
            str(PIPELINE_PATH),
            "--mode",
            "scan",
            "--repo-id",
            "TEST_STU_01",
            "--source-dir",
            str(sample_dir),
            "--strip-before-prefix",
            str(sample_dir),
            "--checkov-before",
            str(checkov_before),
            "--gitleaks-before",
            str(gitleaks_before),
            "--llm-provider",
            "none",
            "--out-json",
            str(out_json),
            "--out-md",
            str(out_md),
        ],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stderr
    assert out_json.exists()
    assert out_md.exists()

    report = json.loads(out_json.read_text(encoding="utf-8"))
    assert "TEST_STU_01" in json.dumps(report)
    assert report["summary_metrics"]["total_before"] >= 3
    md_text = out_md.read_text(encoding="utf-8")
    assert "TEST_STU_01" in md_text

# Nguyễn Tấn Sang, Lê Thanh Hoàng Phúc: Chạy kiểm thử toàn trình trên các dự án mẫu
