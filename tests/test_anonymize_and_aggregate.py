import json
import subprocess
import sys
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parents[1]
PIPELINE_PATH = ROOT_DIR / "scripts" / "pipeline.py"


def test_secret_redaction_and_aggregate_mode(tmp_path: Path):
    repos_dir = tmp_path / "repos"
    repos_dir.mkdir()

    sample_dir = tmp_path / "repo_raw"
    sample_dir.mkdir()
    secret_val = "ghp_1234567890abcdefghijklmnopqrstuvwx"
    (sample_dir / "config.py").write_text(f'TOKEN = "{secret_val}"\n', encoding="utf-8")

    gitleaks_json = tmp_path / "gl.json"
    gitleaks_json.write_text(
        json.dumps(
            [
                {
                    "RuleID": "github-pat",
                    "Description": "GitHub Personal Access Token",
                    "File": str(sample_dir / "config.py"),
                    "StartLine": 1,
                    "Secret": secret_val,
                }
            ]
        ),
        encoding="utf-8",
    )

    repo_report = repos_dir / "STU_ANON_01.json"
    proc_scan = subprocess.run(
        [
            sys.executable,
            str(PIPELINE_PATH),
            "--mode",
            "scan",
            "--repo-id",
            "STU_ANON_01",
            "--source-dir",
            str(sample_dir),
            "--strip-before-prefix",
            str(sample_dir),
            "--gitleaks-before",
            str(gitleaks_json),
            "--llm-provider",
            "none",
            "--out-json",
            str(repo_report),
            "--out-md",
            str(repos_dir / "STU_ANON_01.md"),
        ],
        capture_output=True,
        text=True,
    )
    assert proc_scan.returncode == 0, proc_scan.stderr
    raw_report_text = repo_report.read_text(encoding="utf-8")
    # Đảm bảo bí mật thô không bị rò rỉ nguyên văn trong báo cáo đầu ra
    assert secret_val not in raw_report_text

    agg_json = tmp_path / "agg.json"
    agg_md = tmp_path / "AGG.md"
    proc_agg = subprocess.run(
        [
            sys.executable,
            str(PIPELINE_PATH),
            "--mode",
            "aggregate",
            "--aggregate-dir",
            str(repos_dir),
            "--out-json",
            str(agg_json),
            "--out-md",
            str(agg_md),
        ],
        capture_output=True,
        text=True,
    )
    assert proc_agg.returncode == 0, proc_agg.stderr
    assert agg_json.exists()
    assert agg_md.exists()
