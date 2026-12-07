#!/usr/bin/env python3
"""
IaC Security Scanning, Sanitization, Remediation & Verification Pipeline.

Supports:
1. `scan` mode: Scan a single repository/folder (Checkov + Gitleaks), redact secrets,
   classify findings, generate remediation suggestions via GitHub Models API,
   and produce statistical tables without fabricating re-scan pass rates.
2. `verify` mode: Compare before/after scans to compute accurate overall and per-category
   re-scan pass rates.
3. `aggregate` mode: Combine multiple per-repo JSON reports (e.g., anonymized student
   projects) into cross-project thesis statistics.
"""

import argparse
import glob
import importlib.metadata
import json
import os
import re
import shutil
import subprocess
import time
import urllib.error
import urllib.request
from collections import Counter, defaultdict
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Sequence, Tuple

CAT_ACCESS = "Mở cổng / Quyền truy cập quá rộng"
CAT_STORAGE = "Kho lưu trữ công khai"
CAT_SECRETS = "Bí mật ghi cứng trong mã"
CAT_OTHER = "Cấu hình bảo mật IaC khác"

RULE_DESC_VI: Dict[str, str] = {
    "CKV_AWS_16": "Mã hóa dữ liệu lưu trữ (at rest) cho RDS",
    "CKV_AWS_17": "Không cho phép truy cập công khai (publicly accessible) vào RDS",
    "CKV_AWS_18": "Bật ghi nhật ký truy cập (access logging) cho S3 bucket",
    "CKV_AWS_19": "Bật mã hóa mặc định cho dữ liệu trên S3 bucket",
    "CKV_AWS_20": "S3 bucket không được dùng ACL cho phép ĐỌC công khai",
    "CKV_AWS_21": "Bật lưu phiên bản (versioning) cho S3 bucket",
    "CKV_AWS_23": "Mỗi Security Group và rule cần có mô tả (description)",
    "CKV_AWS_24": "Không mở cổng SSH (22) từ toàn Internet (0.0.0.0/0)",
    "CKV_AWS_25": "Không mở cổng RDP (3389) từ toàn Internet (0.0.0.0/0)",
    "CKV_AWS_41": "Không ghi cứng AWS access key / secret key trong provider",
    "CKV_AWS_53": "Bật chặn ACL công khai (block_public_acls) cho S3 bucket",
    "CKV_AWS_54": "Bật chặn policy công khai (block_public_policy) cho S3 bucket",
    "CKV_AWS_55": "Bật bỏ qua ACL công khai (ignore_public_acls) cho S3 bucket",
    "CKV_AWS_56": "Bật hạn chế bucket công khai (restrict_public_buckets) cho S3",
    "CKV_AWS_57": "S3 bucket không được dùng ACL cho phép GHI công khai",
    "CKV_AWS_79": "Bắt buộc dùng IMDSv2 (http_tokens = required) cho EC2",
    "CKV_AWS_88": "EC2 instance không nên gán địa chỉ IP công khai",
    "CKV_AWS_118": "Bật giám sát nâng cao (enhanced monitoring) cho RDS",
    "CKV_AWS_126": "Bật giám sát chi tiết (detailed monitoring) cho EC2",
    "CKV_AWS_129": "Bật xuất nhật ký (logs) cho RDS",
    "CKV_AWS_133": "Bật sao lưu (backup retention) cho RDS",
    "CKV_AWS_135": "Bật tối ưu EBS cho EC2 instance",
    "CKV_AWS_144": "Bật sao lưu liên vùng (cross-region replication) cho S3 bucket",
    "CKV_AWS_145": "Mã hóa S3 bucket mặc định bằng KMS",
    "CKV_AWS_157": "Bật chế độ Multi-AZ cho RDS",
    "CKV_AWS_161": "Bật xác thực IAM cho RDS database",
    "CKV_AWS_226": "Bật tự động nâng cấp phiên bản nhỏ cho RDS",
    "CKV_AWS_260": "Không mở cổng HTTP (80) từ toàn Internet (0.0.0.0/0)",
    "CKV_AWS_293": "Bật bảo vệ chống xóa (deletion protection) cho RDS",
    "CKV_AWS_353": "Bật Performance Insights cho RDS",
    "CKV_AWS_382": "Không mở toàn bộ lưu lượng đi ra (egress 0.0.0.0/0 port -1)",
    "CKV2_AWS_5": "Security Group phải được gắn vào tài nguyên sử dụng",
    "CKV2_AWS_6": "S3 bucket phải có cấu hình Public Access Block",
    "CKV2_AWS_30": "Bật Query Logging cho Postgres RDS",
    "CKV2_AWS_41": "Gắn IAM role cho EC2 instance",
    "CKV2_AWS_60": "Bật sao chép tags sang snapshot cho RDS",
    "CKV2_AWS_61": "S3 bucket cần có cấu hình vòng đời (lifecycle)",
    "CKV2_AWS_62": "S3 bucket nên bật thông báo sự kiện (event notifications)",
    "CKV_K8S_8": "Cấu hình Liveness Probe cho container Kubernetes",
    "CKV_K8S_9": "Cấu hình Readiness Probe cho container Kubernetes",
    "CKV_K8S_10": "Thiết lập giới hạn tối thiểu CPU (CPU requests) cho container",
    "CKV_K8S_11": "Thiết lập giới hạn tối đa CPU (CPU limits) cho container",
    "CKV_K8S_12": "Thiết lập giới hạn tối thiểu RAM (Memory requests) cho container",
    "CKV_K8S_13": "Thiết lập giới hạn tối đa RAM (Memory limits) cho container",
    "CKV_K8S_14": "Cố định tag image Kubernetes, không dùng :latest hoặc để trống",
    "CKV_K8S_15": "Đặt imagePullPolicy: Always cho container Kubernetes",
    "CKV_K8S_16": "Không chạy container Kubernetes ở chế độ đặc quyền (privileged)",
    "CKV_K8S_20": "Không cho phép leo thang đặc quyền (allowPrivilegeEscalation)",
    "CKV_K8S_21": "Không dùng namespace mặc định (default) trong Kubernetes",
    "CKV_K8S_22": "Dùng hệ thống tệp chỉ đọc (readOnlyRootFilesystem) cho container",
    "CKV_K8S_23": "Hạn chế chạy container với quyền root",
    "CKV_K8S_28": "Loại bỏ quyền mạng NET_RAW khỏi container",
    "CKV_K8S_29": "Áp dụng securityContext cho Pod và container",
    "CKV_K8S_31": "Thiết lập seccomp profile (docker/default hoặc runtime/default)",
    "CKV_K8S_35": "Ưu tiên mount Secret dạng tệp thay vì biến môi trường",
    "CKV_K8S_37": "Hạn chế cấp thêm Linux capabilities cho container",
    "CKV_K8S_38": "Chỉ mount Service Account Token khi thực sự cần thiết",
    "CKV_K8S_40": "Chạy container với UID cao để tránh xung đột với máy chủ",
    "CKV_K8S_43": "Nên dùng image digest (SHA256) thay cho tag thông thường",
    "CKV2_K8S_6": "Pod cần có NetworkPolicy kiểm soát lưu lượng mạng đi kèm",
    "CKV_DOCKER_1": "Không mở cổng SSH (22) trong Dockerfile",
    "CKV_DOCKER_2": "Bổ sung HEALTHCHECK cho Dockerfile",
    "CKV_DOCKER_3": "Tạo và sử dụng USER không đặc quyền (non-root) trong Dockerfile",
    "CKV_DOCKER_4": "Dùng COPY thay cho ADD trong Dockerfile",
    "CKV_DOCKER_7": "Không dùng tag :latest cho base image trong Dockerfile",
    "CKV_SECRET_2": "Phát hiện AWS Access Key ghi cứng trong mã",
    "CKV_SECRET_6": "Phát hiện chuỗi bí mật có độ ngẫu nhiên cao (high entropy) trong mã",
}


def translate_rule_name(rule_id: str, rule_name: str) -> str:
    """Return a natural Vietnamese description while preserving standard technical terms."""
    rid = (rule_id or "").upper()
    if rid in RULE_DESC_VI:
        return RULE_DESC_VI[rid]
    text = (rule_name or "").strip()
    if not text:
        return rid
    replacements = [
        (r"(?i)^Ensure that\s+", "Đảm bảo "),
        (r"(?i)^Ensure no\s+", "Đảm bảo không có "),
        (r"(?i)^Ensure every\s+", "Đảm bảo mọi "),
        (r"(?i)^Ensure\s+", "Đảm bảo "),
        (r"(?i)^Minimize the admission of\s+", "Hạn chế cấp phép "),
        (r"(?i)\bshould not be used\b", "không nên sử dụng"),
        (r"(?i)\bshould be set\b", "cần được thiết lập"),
        (r"(?i)\bshould be configured\b", "cần được cấu hình"),
        (r"(?i)\bshould have\b", "nên có"),
        (r"(?i)\bshould not have\b", "không nên có"),
        (r"(?i)\bis enabled\b", "được bật"),
        (r"(?i)\bis attached to\b", "được gắn vào"),
        (r"(?i)\bhas a\b", "có"),
        (r"(?i)\bhas\b", "có"),
    ]
    for pat, rep in replacements:
        text = re.sub(pat, rep, text)
    return text

ALL_CATEGORIES = [CAT_ACCESS, CAT_STORAGE, CAT_SECRETS, CAT_OTHER]

SECRET_RULE_IDS = {
    "CKV_AWS_41",
    "CKV_SECRET_2",
    "CKV_SECRET_6",
}

STORAGE_RULE_IDS = {
    "CKV_AWS_19",
    "CKV_AWS_20",
    "CKV_AWS_53",
    "CKV_AWS_54",
    "CKV_AWS_55",
    "CKV_AWS_56",
    "CKV_AWS_57",
    "CKV2_AWS_6",
}

ACCESS_RULE_IDS = {
    "CKV_AWS_17",
    "CKV_AWS_24",
    "CKV_AWS_25",
    "CKV_AWS_88",
    "CKV_AWS_260",
    "CKV_AWS_277",
    "CKV_AWS_382",
    "CKV_K8S_16",
    "CKV_K8S_20",
    "CKV_K8S_23",
    "CKV_K8S_37",
    "CKV_K8S_38",
    "CKV_K8S_40",
    "CKV_DOCKER_1",
    "CKV_DOCKER_3",
}

# Values that represent safe references/booleans rather than literal hardcoded secrets.
SAFE_VALUE_PREFIXES = ("var.", "local.", "data.", "aws_", "${", "<REDACTED")
SAFE_LITERAL_VALUES = {"true", "false", "null", "none", "optional", "required"}

SECRET_PATTERNS = [
    (re.compile(r'-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----'), '<REDACTED_PRIVATE_KEY>'),
    (re.compile(r'\b(AKIA|ASIA)[0-9A-Z]{16}\b'), '<REDACTED_AWS_ACCESS_KEY>'),
    (re.compile(r'\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b'), '<REDACTED_GITHUB_TOKEN>'),
    (re.compile(r'\bgithub_pat_[A-Za-z0-9_]{20,}\b'), '<REDACTED_GITHUB_TOKEN>'),
    (re.compile(r'\bsk_(live|test)_[A-Za-z0-9]{16,}\b'), '<REDACTED_API_KEY>'),
    (re.compile(r'(arn:aws:[a-z0-9-]+:[a-z0-9-]*:+)\d{12}(:)'), r'\1<REDACTED_ACCOUNT_ID>\2'),
    (re.compile(r'[A-Za-z]:\\Users\\[^\\/\s"\']+'), '<USER_HOME>'),
    (re.compile(r'/home/[^/\s"\']+'), '<USER_HOME>'),
]

KV_SECRET_PATTERN = re.compile(
    r'(?i)\b([A-Za-z0-9_]*(?:secret_key|secret_access_key|password|passwd|jwt_secret|api_key|private_key|access_key|auth_token)\b)\s*([:=])\s*(["\']?)([^"\'\s\r\n]+)\3'
)
K8S_ENV_VALUE_PATTERN = re.compile(
    r'(?im)^(\s*value:\s*)(["\']?)([^"\'\r\n]+)\2'
)
HIGH_ENTROPY_PATTERN = re.compile(r'(?<![A-Za-z0-9/+=_-])([A-Za-z0-9/+=]{40})(?![A-Za-z0-9/+=_-])')


def _is_safe_secret_placeholder(val: str) -> bool:
    stripped = val.strip().strip("\"'")
    lower = stripped.lower()
    if not stripped or lower in SAFE_LITERAL_VALUES:
        return True
    return stripped.startswith(SAFE_VALUE_PREFIXES)


def redact_sensitive_data(snippet: str) -> str:
    """Redact credentials, tokens, high-entropy strings, and local user paths."""
    if not snippet:
        return ""
    cleaned = snippet
    for pattern, replacement in SECRET_PATTERNS:
        cleaned = pattern.sub(replacement, cleaned)

    def _replace_kv(match: re.Match) -> str:
        key, sep, quote, val = match.groups()
        if _is_safe_secret_placeholder(val):
            return match.group(0)
        return f"{key}{sep}{quote}<REDACTED_SECRET>{quote}"

    cleaned = KV_SECRET_PATTERN.sub(_replace_kv, cleaned)

    def _replace_k8s_val(match: re.Match) -> str:
        prefix, quote, val = match.groups()
        if _is_safe_secret_placeholder(val):
            return match.group(0)
        return f'{prefix}"<REDACTED_SECRET>"'

    cleaned = K8S_ENV_VALUE_PATTERN.sub(_replace_k8s_val, cleaned)
    cleaned = HIGH_ENTROPY_PATTERN.sub("<REDACTED_HIGH_ENTROPY_KEY>", cleaned)
    return cleaned


def normalize_file_path(file_path: str, strip_prefixes: Sequence[str] = ()) -> str:
    """Normalize OS path separators and optionally strip comparison root prefixes."""
    norm = (file_path or "").replace("\\", "/").lstrip("/")
    for prefix in strip_prefixes:
        clean_prefix = prefix.replace("\\", "/").strip("/")
        if clean_prefix and norm.startswith(f"{clean_prefix}/"):
            norm = norm[len(clean_prefix) + 1 :]
    return norm


def classify_category(rule_id: str, rule_name: str, tool: str = "Checkov") -> str:
    """Classify a finding into one of the four standardized IaC security categories."""
    rid = (rule_id or "").upper()
    text = f"{rid} {rule_name or ''}".lower()

    if tool.lower() == "gitleaks" or rid in SECRET_RULE_IDS or rid.startswith("CKV_SECRET_"):
        return CAT_SECRETS
    if any(k in text for k in ("hardcoded", "hard coded", "password", "credential", "private key")):
        return CAT_SECRETS

    if rid in STORAGE_RULE_IDS:
        return CAT_STORAGE
    if any(w in text for w in ("s3", "bucket", "storage", "blob")) and any(
        w in text for w in ("public", "acl", "access block", "restrict_public")
    ):
        return CAT_STORAGE

    if rid in ACCESS_RULE_IDS:
        return CAT_ACCESS
    if any(
        k in text
        for k in (
            "0.0.0.0",
            "ingress",
            "egress",
            "security group",
            "publicly accessible",
            "public ip",
            "privileged",
            "allowprivilegeescalation",
            "root container",
            "hostnetwork",
            "hostpid",
            "hostipc",
            "net_raw",
            "capabilities",
            "service account token",
        )
    ):
        return CAT_ACCESS

    return CAT_OTHER


def find_gitleaks_executable() -> Optional[str]:
    """Locate gitleaks on PATH or in standard Windows WinGet install folders."""
    on_path = shutil.which("gitleaks")
    if on_path:
        return on_path
    local_app = os.getenv("LOCALAPPDATA", "")
    if local_app:
        winget_link = os.path.join(local_app, "Microsoft", "WinGet", "Links", "gitleaks.exe")
        if os.path.isfile(winget_link):
            return winget_link
        matches = glob.glob(
            os.path.join(local_app, "Microsoft", "WinGet", "Packages", "Gitleaks.Gitleaks*", "gitleaks.exe")
        )
        if matches:
            return matches[0]
    return None


def _load_json_safe(path: Optional[str]) -> Any:
    if not path or not os.path.exists(path):
        return None
    with open(path, "r", encoding="utf-8") as f:
        raw = f.read().strip()
    if not raw:
        return None
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return None


def has_valid_scan_payload(path: Optional[str]) -> bool:
    """Return True only if path holds a non-empty Checkov, Gitleaks, or Prowler JSON payload."""
    data = _load_json_safe(path)
    if data is None:
        return False
    if isinstance(data, list):
        if len(data) == 0:
            return False
        return any(
            isinstance(item, dict)
            and (
                item.get("results") is not None
                or item.get("RuleID") is not None
                or item.get("CheckID") is not None
                or item.get("status_code") is not None
            )
            for item in data
        )
    if isinstance(data, dict):
        return "results" in data
    return False


def parse_prowler_findings(
    prowler_path: Optional[str],
    repo_id: str = "REPO_LAB_01",
    seen_keys: Optional[set] = None,
) -> List[Dict[str, Any]]:
    """Parse Prowler v3 legacy JSON or v4 OCSF JSON findings into the unified schema."""
    results: List[Dict[str, Any]] = []
    if seen_keys is None:
        seen_keys = set()

    data = _load_json_safe(prowler_path)
    if not isinstance(data, list):
        return results

    for idx, item in enumerate(data, start=1):
        if not isinstance(item, dict):
            continue

        # Detect Prowler v4 OCSF format vs Prowler v3 legacy JSON format
        if "status_code" in item or "finding_info" in item:
            if str(item.get("status_code", "")).upper() != "FAIL":
                continue
            finding_info = item.get("finding_info") or {}
            metadata = item.get("metadata") or {}
            resources = item.get("resources") or [{}]
            res0 = resources[0] if isinstance(resources[0], dict) else {}
            unmapped = item.get("unmapped") or {}

            rule_id = str(
                unmapped.get("check_id")
                or metadata.get("event_code")
                or finding_info.get("uid")
                or f"PROWLER_CHECK_{idx}"
            )
            rule_name = str(finding_info.get("title") or item.get("status_detail") or rule_id)
            resource_id = str(res0.get("uid") or res0.get("name") or "cloud-resource")
            service = str(res0.get("group", {}).get("name") if isinstance(res0.get("group"), dict) else res0.get("type") or "aws")
            snippet = str(item.get("status_detail") or finding_info.get("desc") or resource_id)
        else:
            if str(item.get("Status", "")).upper() != "FAIL":
                continue
            rule_id = str(item.get("CheckID") or f"PROWLER_CHECK_{idx}")
            rule_name = str(item.get("CheckTitle") or item.get("StatusExtended") or rule_id)
            resource_id = str(item.get("ResourceArn") or item.get("ResourceId") or "cloud-resource")
            service = str(item.get("ServiceName") or "aws")
            snippet = str(item.get("StatusExtended") or item.get("Risk") or resource_id)

        norm_resource = redact_sensitive_data(resource_id)
        dedup_key = (repo_id, norm_resource, rule_id, 0)
        if dedup_key in seen_keys:
            continue
        seen_keys.add(dedup_key)

        results.append(
            {
                "finding_id": f"{repo_id}_{rule_id}_{idx}",
                "repo_id": repo_id,
                "tool": "Prowler",
                "framework": f"cloud-runtime:{service}",
                "category": classify_category(rule_id, f"{rule_name} {snippet}", "Prowler"),
                "rule_id": rule_id,
                "rule_name": rule_name,
                "file_path": norm_resource,
                "line_start": 0,
                "line_end": 0,
                "sanitized_code": redact_sensitive_data(snippet),
                "eligible_for_llm": True,
            }
        )
    return results


def normalize_findings(
    checkov_path: Optional[str],
    gitleaks_path: Optional[str],
    repo_id: str = "REPO_LAB_01",
    strip_prefixes: Sequence[str] = (),
    prowler_path: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """Parse Checkov, Gitleaks & optional Prowler JSON reports into a unified, redacted finding schema."""
    normalized: List[Dict[str, Any]] = []
    seen_keys = set()

    checkov_data = _load_json_safe(checkov_path)
    if checkov_data:
        blocks = checkov_data if isinstance(checkov_data, list) else [checkov_data]
        for block in blocks:
            if not isinstance(block, dict):
                continue
            check_type = block.get("check_type", "iac")
            failed = block.get("results", {}).get("failed_checks", [])
            for item in failed:
                file_path = normalize_file_path(item.get("file_path", ""), strip_prefixes)
                rule_id = item.get("check_id", "UNKNOWN_RULE")
                rule_name = item.get("check_name", "")
                line_range = item.get("file_line_range") or [0, 0]
                line_start = line_range[0] if len(line_range) > 0 else 0
                line_end = line_range[1] if len(line_range) > 1 else line_start
                dedup_key = (repo_id, file_path, rule_id, line_start)
                if dedup_key in seen_keys:
                    continue
                seen_keys.add(dedup_key)

                raw_code = "".join(line[1] for line in item.get("code_block", []) if len(line) > 1)
                normalized.append(
                    {
                        "finding_id": f"{repo_id}_{rule_id}_L{line_start}",
                        "repo_id": repo_id,
                        "tool": "Checkov",
                        "framework": check_type,
                        "category": classify_category(rule_id, rule_name, "Checkov"),
                        "rule_id": rule_id,
                        "rule_name": rule_name,
                        "file_path": file_path,
                        "line_start": line_start,
                        "line_end": line_end,
                        "sanitized_code": redact_sensitive_data(raw_code),
                        "eligible_for_llm": True,
                    }
                )

    gitleaks_data = _load_json_safe(gitleaks_path)
    if isinstance(gitleaks_data, list):
        for leak in gitleaks_data:
            if not isinstance(leak, dict):
                continue
            file_path = normalize_file_path(leak.get("File", ""), strip_prefixes)
            rule_id = leak.get("RuleID", "GITLEAKS_SECRET")
            rule_name = leak.get("Description", "Hardcoded secret detected")
            start_line = leak.get("StartLine", 0)
            end_line = leak.get("EndLine", start_line)
            dedup_key = (repo_id, file_path, rule_id, start_line)
            if dedup_key in seen_keys:
                continue
            seen_keys.add(dedup_key)

            normalized.append(
                {
                    "finding_id": f"{repo_id}_{rule_id}_L{start_line}",
                    "repo_id": repo_id,
                    "tool": "Gitleaks",
                    "framework": "secrets",
                    "category": CAT_SECRETS,
                    "rule_id": rule_id,
                    "rule_name": rule_name,
                    "file_path": file_path,
                    "line_start": start_line,
                    "line_end": end_line,
                    "sanitized_code": redact_sensitive_data(leak.get("Match", "")),
                    "eligible_for_llm": True,
                }
            )

    if prowler_path:
        normalized.extend(parse_prowler_findings(prowler_path, repo_id=repo_id, seen_keys=seen_keys))

    return normalized


GITHUB_MODELS_ENDPOINT = "https://models.github.ai/inference/chat/completions"

LLM_PROVIDER_CONFIG: Dict[str, Dict[str, Any]] = {
    "gemini": {
        "label": "Gemini API",
        "endpoint": "https://generativelanguage.googleapis.com/v1beta/models",
        "env_vars": ("GEMINI_API_KEY", "GOOGLE_API_KEY"),
        "model_env_vars": ("GEMINI_MODEL", "LLM_MODEL"),
        "models": [
            "gemini-2.5-flash",
            "gemini-2.5-flash-lite",
            "gemini-3-flash",
            "gemini-2.0-flash",
            "gemini-flash-latest",
        ],
    },
    "groq": {
        "label": "Groq API",
        "endpoint": "https://api.groq.com/openai/v1/chat/completions",
        "env_vars": ("GROQ_API_KEY",),
        "model_env_vars": ("GROQ_MODEL", "LLM_MODEL"),
        "models": ["llama-3.3-70b-versatile", "llama-3.1-8b-instant"],
    },
    "openrouter": {
        "label": "OpenRouter API",
        "endpoint": "https://openrouter.ai/api/v1/chat/completions",
        "env_vars": ("OPENROUTER_API_KEY",),
        "model_env_vars": ("OPENROUTER_MODEL", "LLM_MODEL"),
        "models": ["openai/gpt-4o-mini", "google/gemini-2.0-flash-001", "meta-llama/llama-3.3-70b-instruct:free"],
    },
    "openai": {
        "label": "OpenAI API",
        "endpoint": "https://api.openai.com/v1/chat/completions",
        "env_vars": ("OPENAI_API_KEY", "LLM_API_KEY"),
        "model_env_vars": ("OPENAI_MODEL", "LLM_MODEL"),
        "models": ["gpt-4o-mini", "gpt-4o"],
    },
    "github": {
        "label": "GitHub Models API",
        "endpoint": GITHUB_MODELS_ENDPOINT,
        "env_vars": ("GH_MODELS_TOKEN", "GITHUB_TOKEN"),
        "model_env_vars": ("GITHUB_MODELS_MODEL", "LLM_MODEL"),
        "models": [
            "openai/gpt-4o-mini",
            "openai/gpt-4.1-mini",
            "meta/meta-llama-3.3-70b-instruct",
            "openai/gpt-4o",
        ],
    },
}

PROVIDER_PRIORITY = ["gemini", "groq", "openrouter", "openai", "github"]
FALLBACK_GITHUB_MODELS = LLM_PROVIDER_CONFIG["github"]["models"]

_ACTIVE_LLM_INFO: Dict[str, str] = {"provider": "", "model": ""}


def _clean_secret_env(val: Optional[str]) -> Optional[str]:
    if not val:
        return None
    cleaned = val.strip().strip("\"'")
    return cleaned or None


def get_github_models_token() -> Optional[str]:
    """Return GH_MODELS_TOKEN (preferred in Codespaces) or GITHUB_TOKEN (Actions)."""
    return _clean_secret_env(os.getenv("GH_MODELS_TOKEN")) or _clean_secret_env(os.getenv("GITHUB_TOKEN"))


def _get_provider_token(prov: str) -> Optional[str]:
    cfg = LLM_PROVIDER_CONFIG.get(prov)
    if not cfg:
        return None
    for env_name in cfg["env_vars"]:
        tok = _clean_secret_env(os.getenv(env_name))
        if tok:
            return tok
    return None


def resolve_llm_provider(llm_provider: str = "auto") -> Tuple[str, Optional[str]]:
    """Resolve active LLM provider and credential across supported OpenAI-compatible APIs."""
    prov = (llm_provider or "auto").strip().lower()
    if prov == "none":
        return "none", None
    if prov != "auto":
        tok = _get_provider_token(prov)
        return (prov, tok) if tok else ("none", None)
    for candidate in PROVIDER_PRIORITY:
        tok = _get_provider_token(candidate)
        if tok:
            return candidate, tok
    return "none", None


def get_candidate_models_for_provider(provider: str, preferred_model: Optional[str] = None) -> List[str]:
    cfg = LLM_PROVIDER_CONFIG.get(provider) or LLM_PROVIDER_CONFIG["github"]
    pref = (preferred_model or "").strip()
    if not pref or pref.lower() == "auto":
        for env_name in cfg["model_env_vars"]:
            val = (os.getenv(env_name) or "").strip()
            if val and val.lower() != "auto":
                pref = val
                break
    ordered: List[str] = []
    if pref and pref.lower() != "auto":
        ordered.append(pref)
    for m in cfg["models"]:
        if m not in ordered:
            ordered.append(m)
    return ordered


def get_github_candidate_models(preferred_model: Optional[str] = None) -> List[str]:
    return get_candidate_models_for_provider("github", preferred_model)


def get_provider_endpoint(provider: str) -> str:
    if provider == "openai":
        custom = (os.getenv("LLM_BASE_URL") or os.getenv("OPENAI_BASE_URL") or "").strip().rstrip("/")
        if custom:
            return custom if custom.endswith("/chat/completions") else f"{custom}/chat/completions"
    cfg = LLM_PROVIDER_CONFIG.get(provider) or LLM_PROVIDER_CONFIG["github"]
    return cfg["endpoint"]


def translate_llm_error_vi(provider_label: str, code: Optional[int], detail: str) -> str:
    """Translate common OpenAI-compatible HTTP errors into concise Vietnamese."""
    if code in (401, 403):
        return f"API key của {provider_label} chưa hợp lệ hoặc thiếu quyền (HTTP {code})."
    if code == 429:
        return f"Vượt giới hạn lượt gọi {provider_label} (HTTP 429), vui lòng chờ một lát."
    if code == 404:
        return f"Không tìm thấy mô hình trên {provider_label} (HTTP 404): {detail}" if detail else f"Không tìm thấy mô hình trên {provider_label} (HTTP 404)."
    if code in (500, 502, 503):
        return f"Máy chủ {provider_label} đang bận tạm thời (HTTP {code}), vui lòng thử lại sau."
    return f"Lỗi kết nối {provider_label} (HTTP {code}): {detail}" if code else f"Lỗi kết nối {provider_label}: {detail}"


def translate_github_models_error_vi(code: Optional[int], detail: str) -> str:
    """Translate common GitHub Models HTTP errors into concise Vietnamese."""
    return translate_llm_error_vi("GitHub Models API", code, detail)


def call_gemini_native_chat(
    token: str,
    messages: List[Dict[str, str]],
    candidate_models: Optional[List[str]] = None,
    response_format: Optional[Dict[str, Any]] = None,
    temperature: float = 0.2,
    timeout_sec: int = 90,
) -> Tuple[Optional[str], Optional[str], str, str]:
    """Call Google Gemini / Vertex AI Express Mode native generateContent REST API."""
    clean_tok = _clean_secret_env(token) or ""
    models = list(candidate_models or get_candidate_models_for_provider("gemini"))[:5]
    last_status = "LLM_API_ERROR"
    last_msg = "Không thể kết nối Gemini API."

    system_parts: List[str] = []
    contents: List[Dict[str, Any]] = []
    for msg in messages:
        role = (msg.get("role") or "user").lower()
        content = msg.get("content") or ""
        if role == "system":
            system_parts.append(content)
        else:
            gem_role = "model" if role == "assistant" else "user"
            contents.append({"role": gem_role, "parts": [{"text": content}]})

    if clean_tok.startswith("AQ."):
        base_urls = [
            "https://aiplatform.googleapis.com/v1/publishers/google/models",
            "https://generativelanguage.googleapis.com/v1beta/models",
        ]
    else:
        base_urls = [
            "https://generativelanguage.googleapis.com/v1beta/models",
            "https://aiplatform.googleapis.com/v1/publishers/google/models",
        ]

    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "User-Agent": "iac-sec-remediation/1.0",
        "x-goog-api-key": clean_tok,
    }

    for base_url in base_urls:
        for model_name in models:
            clean_model = model_name.split("/", 1)[-1] if model_name.startswith("models/") else model_name
            url = f"{base_url}/{clean_model}:generateContent"
            use_resp_fmt = response_format is not None and response_format.get("type") == "json_object"
            for attempt in range(2):
                gen_cfg: Dict[str, Any] = {"temperature": temperature}
                if use_resp_fmt:
                    gen_cfg["responseMimeType"] = "application/json"
                body: Dict[str, Any] = {
                    "contents": contents,
                    "generationConfig": gen_cfg,
                }
                if system_parts:
                    body["systemInstruction"] = {"parts": [{"text": "\n".join(system_parts)}]}

                req = urllib.request.Request(
                    url,
                    data=json.dumps(body).encode("utf-8"),
                    headers=headers,
                )
                try:
                    with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
                        raw_body = resp.read().decode("utf-8", errors="replace").strip()
                        res_json = json.loads(raw_body)
                        candidates = res_json.get("candidates") or []
                        if not candidates:
                            last_status = "LLM_PARSE_ERROR"
                            last_msg = f"[{clean_model}] Gemini API không trả về candidates."
                            break
                        parts = ((candidates[0].get("content") or {}).get("parts")) or []
                        text = "".join(str(p.get("text") or "") for p in parts)
                        if not text:
                            last_status = "LLM_PARSE_ERROR"
                            last_msg = f"[{clean_model}] Gemini API trả về nội dung rỗng."
                            break
                        _ACTIVE_LLM_INFO["provider"] = "gemini"
                        _ACTIVE_LLM_INFO["model"] = clean_model
                        return text, clean_model, "LLM_API_SUCCESS", ""
                except urllib.error.HTTPError as exc:
                    detail = ""
                    try:
                        err_body = exc.read().decode("utf-8", errors="replace")
                        err_json = json.loads(err_body)
                        if isinstance(err_json, list) and err_json:
                            err_json = err_json[0]
                        detail = (
                            err_json.get("error", {}).get("message")
                            if isinstance(err_json, dict) and isinstance(err_json.get("error"), dict)
                            else (err_json.get("message") if isinstance(err_json, dict) else err_body)
                        ) or err_body
                    except Exception:
                        detail = str(exc)
                    last_status = f"LLM_API_ERROR (HTTP {exc.code})"
                    last_msg = f"[{clean_model}] {translate_llm_error_vi('Gemini API', exc.code, detail)}"
                    if exc.code in (401, 403):
                        break
                    if exc.code in (400, 422) and use_resp_fmt and attempt == 0:
                        use_resp_fmt = False
                        continue
                    if exc.code == 404:
                        break
                    if exc.code in (429, 500, 502, 503) and attempt == 0:
                        time.sleep(3)
                        continue
                    break
                except Exception as exc:
                    last_status = "LLM_API_ERROR"
                    last_msg = f"[{clean_model}] {translate_llm_error_vi('Gemini API', None, str(exc))}"
                    if "timed out" in str(exc).lower() and attempt == 0:
                        time.sleep(2)
                        continue
                    break

    return None, None, last_status, last_msg


def call_openai_compatible_chat(
    provider: str,
    token: str,
    messages: List[Dict[str, str]],
    candidate_models: Optional[List[str]] = None,
    response_format: Optional[Dict[str, Any]] = None,
    temperature: float = 0.2,
    timeout_sec: int = 90,
) -> Tuple[Optional[str], Optional[str], str, str]:
    """Call an OpenAI-compatible Chat Completions endpoint with retry & model failover."""
    if provider == "gemini":
        return call_gemini_native_chat(
            token=token,
            messages=messages,
            candidate_models=candidate_models,
            response_format=response_format,
            temperature=temperature,
            timeout_sec=timeout_sec,
        )
    cfg = LLM_PROVIDER_CONFIG.get(provider) or LLM_PROVIDER_CONFIG["github"]
    provider_label = cfg["label"]
    endpoint = get_provider_endpoint(provider)
    clean_tok = _clean_secret_env(token) or ""
    models = list(candidate_models or get_candidate_models_for_provider(provider))[:4]
    last_status = "LLM_API_ERROR"
    last_msg = f"Không thể kết nối {provider_label}."

    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json",
        "User-Agent": "iac-sec-remediation/1.0",
        "Authorization": f"Bearer {clean_tok}",
    }

    for model_name in models:
        use_resp_fmt = response_format is not None
        for attempt in range(2):
            body: Dict[str, Any] = {
                "model": model_name,
                "messages": messages,
                "temperature": temperature,
            }
            if use_resp_fmt and response_format is not None:
                body["response_format"] = response_format

            req = urllib.request.Request(
                endpoint,
                data=json.dumps(body).encode("utf-8"),
                headers=headers,
            )
            try:
                with urllib.request.urlopen(req, timeout=timeout_sec) as resp:
                    raw_body = resp.read().decode("utf-8", errors="replace").strip()
                    if not raw_body:
                        last_status = "LLM_PARSE_ERROR"
                        last_msg = f"[{model_name}] {provider_label} trả về phản hồi rỗng (HTTP {getattr(resp, 'status', 200)})."
                        if attempt == 0:
                            time.sleep(2)
                            continue
                        break
                    if provider == "github" and raw_body.upper() == "OK":
                        last_status = "LLM_API_RETIRED"
                        last_msg = (
                            "GitHub Models API (models.github.ai) đã ngừng hoạt động từ 30/07/2026 (trả về 'OK'). "
                            "Vui lòng đặt GEMINI_API_KEY (miễn phí tại aistudio.google.com/apikey), GROQ_API_KEY hoặc OPENAI_API_KEY."
                        )
                        return None, None, last_status, last_msg
                    try:
                        res_json = json.loads(raw_body)
                    except json.JSONDecodeError:
                        last_status = "LLM_PARSE_ERROR"
                        snippet = raw_body[:160].replace("\n", " ")
                        last_msg = f"[{model_name}] Phản hồi từ {provider_label} không phải JSON (HTTP {getattr(resp, 'status', 200)}): {snippet}"
                        break
                    choices = res_json.get("choices") or []
                    if not choices:
                        last_status = "LLM_PARSE_ERROR"
                        last_msg = f"[{model_name}] Phản hồi từ {provider_label} không có trường choices."
                        break
                    text = (choices[0].get("message") or {}).get("content") or ""
                    _ACTIVE_LLM_INFO["provider"] = provider
                    _ACTIVE_LLM_INFO["model"] = model_name
                    return text, model_name, "LLM_API_SUCCESS", ""
            except urllib.error.HTTPError as exc:
                detail = ""
                try:
                    err_body = exc.read().decode("utf-8", errors="replace")
                    err_json = json.loads(err_body)
                    if isinstance(err_json, list) and err_json:
                        err_json = err_json[0]
                    detail = (
                        err_json.get("error", {}).get("message")
                        if isinstance(err_json, dict) and isinstance(err_json.get("error"), dict)
                        else (err_json.get("message") if isinstance(err_json, dict) else err_body)
                    ) or err_body
                except Exception:
                    detail = str(exc)
                last_status = f"LLM_API_ERROR (HTTP {exc.code})"
                last_msg = f"[{model_name}] {translate_llm_error_vi(provider_label, exc.code, detail)}"
                if exc.code in (401, 403):
                    return None, None, last_status, last_msg
                if exc.code in (400, 422) and use_resp_fmt and attempt == 0:
                    use_resp_fmt = False
                    continue
                if exc.code == 404:
                    break
                if exc.code in (429, 500, 502, 503) and attempt == 0:
                    retry_after = exc.headers.get("Retry-After") if exc.headers else None
                    wait_sec = 3
                    if retry_after and str(retry_after).isdigit():
                        wait_sec = min(max(int(retry_after), 1), 10)
                    time.sleep(wait_sec)
                    continue
                break
            except Exception as exc:
                last_status = "LLM_API_ERROR"
                last_msg = f"[{model_name}] {translate_llm_error_vi(provider_label, None, str(exc))}"
                if "timed out" in str(exc).lower() and attempt == 0:
                    time.sleep(2)
                    continue
                break

    return None, None, last_status, last_msg


def call_github_models_chat(
    token: str,
    messages: List[Dict[str, str]],
    candidate_models: Optional[List[str]] = None,
    response_format: Optional[Dict[str, Any]] = None,
    temperature: float = 0.2,
    timeout_sec: int = 90,
) -> Tuple[Optional[str], Optional[str], str, str]:
    """Backward-compatible wrapper for GitHub Models chat calls."""
    return call_openai_compatible_chat(
        "github",
        token,
        messages,
        candidate_models=candidate_models,
        response_format=response_format,
        temperature=temperature,
        timeout_sec=timeout_sec,
    )


_CACHED_MODELS_BY_PROVIDER: Dict[str, List[str]] = {}


def generate_remediation(
    finding: Dict[str, Any],
    llm_provider: str = "auto",
    cache: Optional[Dict[Tuple[str, str], Dict[str, str]]] = None,
    llm_budget: Optional[List[int]] = None,
    preferred_model: Optional[str] = None,
) -> Dict[str, str]:
    """Generate remediation guidance via GitHub Models API."""
    cache_key = (finding["rule_id"], finding["sanitized_code"])
    if cache is not None and cache_key in cache:
        cached = dict(cache[cache_key])
        cached["cached"] = "true"
        return cached

    if llm_provider == "none":
        return {"status": "LLM_DISABLED", "provider": "none", "suggestion": ""}

    provider, credential = resolve_llm_provider(llm_provider)
    if not credential or provider == "none":
        return {"status": "NO_API_KEY", "provider": "none", "suggestion": ""}

    if llm_budget is not None and llm_budget[0] <= 0:
        return {"status": "LLM_BUDGET_REACHED", "provider": provider, "suggestion": ""}

    prompt = (
        "Bạn là chuyên gia DevSecOps. Hãy phân tích lỗi cấu hình IaC dưới đây và đề xuất cách sửa giữ nguyên chức năng.\n"
        f"- Công cụ: {finding['tool']} ({finding.get('framework', 'iac')})\n"
        f"- Nhóm lỗi: {finding['category']}\n"
        f"- Mã quy tắc: {finding['rule_id']} - {finding.get('rule_name', '')}\n"
        f"- Tệp: {finding['file_path']} (dòng {finding['line_start']})\n"
        f"- Đoạn mã (đã ẩn danh bí mật):\n```\n{finding['sanitized_code']}\n```\n"
        "Trả lời ngắn gọn bằng tiếng Việt theo 3 mục:\n"
        "1. Nguyên nhân & Rủi ro\n"
        "2. Đoạn mã sửa đề xuất (HCL/YAML/Dockerfile cụ thể)\n"
        "3. Cách kiểm chứng lại"
    )
    if llm_budget is not None:
        llm_budget[0] -= 1

    if provider not in _CACHED_MODELS_BY_PROVIDER:
        _CACHED_MODELS_BY_PROVIDER[provider] = get_candidate_models_for_provider(provider, preferred_model)
    candidates = _CACHED_MODELS_BY_PROVIDER[provider]
    messages = [
        {
            "role": "system",
            "content": "Bạn là chuyên gia bảo mật DevSecOps và điện toán đám mây, đưa ra gợi ý khắc phục cấu hình IaC ngắn gọn, chính xác và giữ nguyên chức năng.",
        },
        {"role": "user", "content": prompt},
    ]
    text, used_model, status, err_msg = call_openai_compatible_chat(
        provider,
        credential,
        messages,
        candidate_models=candidates,
        timeout_sec=60,
    )
    if text is not None:
        if used_model and candidates and candidates[0] != used_model:
            candidates.remove(used_model)
            candidates.insert(0, used_model)
        result = {
            "status": "LLM_API_SUCCESS",
            "provider": provider,
            "model": used_model or "",
            "suggestion": text,
        }
        if cache is not None:
            cache[cache_key] = result
        return result
    return {"status": status, "provider": provider, "suggestion": err_msg}

EXTENDED_SCAN_EXTS = {
    ".py", ".ipynb", ".java", ".js", ".ts", ".jsx", ".tsx",
    ".env", ".properties", ".ini", ".conf", ".cfg",
    ".json", ".xml", ".sql",
}

EXTENDED_SKIP_DIRS = {
    ".git", "node_modules", ".venv", "venv", "__pycache__",
    ".terraform", "target", "build", "dist", ".idea", ".vscode",
}

EXTENDED_RULES: List[Tuple[str, str, str, re.Pattern]] = [
    (
        "EXT_BIND_ALL",
        "Ứng dụng lắng nghe mọi địa chỉ (0.0.0.0) hoặc mở CORS '*'",
        CAT_ACCESS,
        re.compile(r'(?i)(?:0\.0\.0\.0|Access-Control-Allow-Origin["\']?\s*[:=]\s*["\']\*["\']|allowedOrigins\s*\(\s*["\']\*["\']|allow_origins\s*=\s*\[\s*["\']\*["\'])'),
    ),
    (
        "EXT_DEBUG_ENABLED",
        "Đang bật chế độ DEBUG trong mã nguồn hoặc cấu hình",
        CAT_OTHER,
        re.compile(r'(?i)\b(?:DEBUG\s*=\s*True|debug\s*=\s*True|spring\.jpa\.show-sql\s*=\s*true)\b'),
    ),
    (
        "EXT_SSL_DISABLED",
        "Tắt kiểm tra chứng chỉ bảo mật TLS/SSL (verify=False)",
        CAT_ACCESS,
        re.compile(r'(?i)(?:verify\s*=\s*False|rejectUnauthorized\s*:\s*false|ssl\s*=\s*False)'),
    ),
    (
        "EXT_PUBLIC_ACL_CODE",
        "Cấu hình quyền truy cập công khai (public-read/write) trong mã SDK",
        CAT_STORAGE,
        re.compile(r'(?i)(?:ACL\s*=\s*["\']public-read(?:-write)?["\']|public-read-write)'),
    ),
    (
        "EXT_HARDCODED_SECRET",
        "Nghi ngờ ghi cứng mật khẩu, secret key hoặc chuỗi kết nối DB chứa mật khẩu",
        CAT_SECRETS,
        re.compile(
            r'(?i)(?:\b(?:password|passwd|db_pass|db_password|secret_key|jwt_secret|api_key|private_key)\b\s*[:=]\s*["\'][^"\']{4,}["\']|(?:mysql|postgres|postgresql|mongodb(?:\+srv)?|redis):\/\/[^:\s"\']+?:[^@\s"\']+@)'
        ),
    ),
    (
        "EXT_INSECURE_EXEC",
        "Thực thi lệnh hệ thống hoặc giải tuần tự không an toàn (shell=True / os.system / eval / pickle)",
        CAT_OTHER,
        re.compile(r'\b(?:os\.system\s*\(|eval\s*\(|pickle\.loads\s*\(|yaml\.load\s*\(|Runtime\.getRuntime\(\)\.exec\s*\()|shell\s*=\s*True'),
    ),
]


def scan_extended_files(
    source_dir: Optional[str],
    repo_id: str,
    seen_keys: Optional[set] = None,
) -> Tuple[List[Dict[str, Any]], int]:
    """Scan non-IaC source and config files (.py, .java, .js, .env, etc.) for security issues."""
    if not source_dir or not os.path.isdir(source_dir):
        return [], 0

    if seen_keys is None:
        seen_keys = set()

    findings: List[Dict[str, Any]] = []
    scanned_count = 0

    for root, dirs, files in os.walk(source_dir):
        dirs[:] = [d for d in dirs if d not in EXTENDED_SKIP_DIRS]
        for fname in files:
            low = fname.lower()
            ext = os.path.splitext(low)[1]
            if ext not in EXTENDED_SCAN_EXTS and not low.startswith(".env"):
                continue

            full_path = os.path.join(root, fname)
            rel_path = os.path.relpath(full_path, source_dir).replace("\\", "/")
            try:
                if os.path.getsize(full_path) > 2 * 1024 * 1024:
                    continue
                with open(full_path, "r", encoding="utf-8", errors="ignore") as fp:
                    lines = fp.readlines()
            except OSError:
                continue

            scanned_count += 1
            for line_no, line_text in enumerate(lines, start=1):
                stripped = line_text.strip()
                if not stripped or stripped.startswith(("#", "//", "/*", "*")):
                    continue
                for rule_id, rule_name, category, pattern in EXTENDED_RULES:
                    if pattern.search(line_text):
                        if rule_id == "EXT_HARDCODED_SECRET" and any(
                            safe in stripped for safe in ("os.getenv", "os.environ", "System.getenv", "${", "<REDACTED", "process.env")
                        ):
                            continue
                        dedup_key = (repo_id, rel_path, rule_id, line_no)
                        if dedup_key in seen_keys:
                            continue
                        seen_keys.add(dedup_key)
                        findings.append(
                            {
                                "finding_id": f"{repo_id}_{rule_id}_L{line_no}",
                                "repo_id": repo_id,
                                "tool": "ExtendedAppScanner",
                                "framework": ext.lstrip(".") or "config",
                                "category": category,
                                "rule_id": rule_id,
                                "rule_name": rule_name,
                                "file_path": rel_path,
                                "line_start": line_no,
                                "line_end": line_no,
                                "sanitized_code": redact_sensitive_data(stripped),
                                "eligible_for_llm": True,
                            }
                        )
    return findings, scanned_count


def collect_tool_metadata(checkov_path: Optional[str], llm_provider: str = "auto") -> Dict[str, str]:
    """Collect tool versions and active LLM model ID for reproducibility (Section 11.4)."""
    checkov_ver = "unknown"
    data = _load_json_safe(checkov_path)
    blocks = data if isinstance(data, list) else ([data] if isinstance(data, dict) else [])
    for b in blocks:
        if isinstance(b, dict):
            ver = (b.get("summary") or {}).get("checkov_version")
            if ver:
                checkov_ver = str(ver)
                break
    if checkov_ver == "unknown":
        try:
            checkov_ver = importlib.metadata.version("checkov")
        except Exception:
            pass

    gitleaks_ver = "Chưa cài đặt"
    gl_bin = find_gitleaks_executable()
    if gl_bin:
        try:
            proc = subprocess.run([gl_bin, "version"], capture_output=True, text=True, timeout=5)
            out = (proc.stdout or proc.stderr or "").strip().splitlines()
            if out:
                gitleaks_ver = out[0].strip()
        except Exception:
            gitleaks_ver = "Đã cài đặt"

    provider, credential = resolve_llm_provider(llm_provider)
    if provider == "none" or not credential:
        llm_desc = "Không dùng (chỉ quét tĩnh)"
    else:
        cfg = LLM_PROVIDER_CONFIG.get(provider) or {}
        label = cfg.get("label", provider)
        active = (
            _ACTIVE_LLM_INFO.get("model")
            if _ACTIVE_LLM_INFO.get("provider") == provider and _ACTIVE_LLM_INFO.get("model")
            else get_candidate_models_for_provider(provider)[0]
        )
        llm_desc = f"{label} ({active})"
    return {
        "checkov_version": checkov_ver,
        "gitleaks_version": gitleaks_ver,
        "llm_provider": provider if credential else "none",
        "llm_model": llm_desc,
    }


def summarize_scan_scope(
    checkov_path: Optional[str],
    source_dir: Optional[str] = None,
    extended_files_scanned: int = 0,
) -> Dict[str, Any]:
    """Count scanned IaC + extended app files vs remaining files (Section 11.4)."""
    iac_files = set()
    passed_checks = 0
    failed_checks = 0
    parsing_errors = 0
    resource_count = 0

    data = _load_json_safe(checkov_path)
    blocks = data if isinstance(data, list) else ([data] if isinstance(data, dict) else [])
    for b in blocks:
        if not isinstance(b, dict):
            continue
        res = b.get("results") or {}
        summary = b.get("summary") or {}
        res_passed = res.get("passed_checks", [])
        res_failed = res.get("failed_checks", [])

        for item in res_passed:
            if item.get("file_path"):
                iac_files.add(normalize_file_path(item["file_path"]))
        for item in res_failed:
            if item.get("file_path"):
                iac_files.add(normalize_file_path(item["file_path"]))

        # When Checkov runs with --quiet, passed_checks list is omitted, so read summary counts.
        passed_checks += int(summary.get("passed") if summary.get("passed") is not None else len(res_passed))
        failed_checks += int(summary.get("failed") if summary.get("failed") is not None else len(res_failed))
        parsing_errors += int(summary.get("parsing_errors") or 0)
        resource_count += int(summary.get("resource_count") or 0)

    total_repo_files = None
    out_of_scope_files = None
    iac_ext_files = 0
    if source_dir and os.path.isdir(source_dir):
        skip_dirs = EXTENDED_SKIP_DIRS
        iac_exts = {".tf", ".tfvars", ".bicep", ".yaml", ".yml"}
        count = 0
        for _, dirs, files in os.walk(source_dir):
            dirs[:] = [d for d in dirs if d not in skip_dirs]
            for fn in files:
                count += 1
                low = fn.lower()
                if low == "dockerfile" or low.endswith(".dockerfile") or os.path.splitext(low)[1] in iac_exts:
                    iac_ext_files += 1
        total_repo_files = count
        effective_iac_files = max(len(iac_files), iac_ext_files if (passed_checks + failed_checks + resource_count) > 0 else 0)
        out_of_scope_files = max(0, count - effective_iac_files - extended_files_scanned)
    else:
        effective_iac_files = len(iac_files)

    has_iac_scope = (passed_checks + failed_checks + resource_count) > 0
    has_any_scope = has_iac_scope or extended_files_scanned > 0
    return {
        "has_iac_scope": has_iac_scope,
        "has_any_scope": has_any_scope,
        "iac_files_scanned": effective_iac_files,
        "extended_files_scanned": extended_files_scanned,
        "resource_count": resource_count,
        "passed_checks": passed_checks,
        "failed_checks": failed_checks,
        "parsing_errors": parsing_errors,
        "total_repo_files": total_repo_files,
        "out_of_scope_files": out_of_scope_files,
    }


def verify_rescan(
    before_findings: List[Dict[str, Any]],
    after_findings: Optional[List[Dict[str, Any]]],
    repo_id: str,
) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    """Compare before/after findings using multiset matching on (file_path, rule_id)."""
    timestamp = datetime.now(timezone.utc).isoformat()
    category_counts = Counter(f["category"] for f in before_findings)

    if after_findings is None:
        summary = {
            "repo_id": repo_id,
            "mode": "scan",
            "timestamp": timestamp,
            "total_before": len(before_findings),
            "total_after": None,
            "total_applied_and_rescanned": 0,
            "passed_rescan_count": None,
            "remaining_count": None,
            "rescan_pass_rate_percent": None,
            "by_category": {
                cat: {
                    "before": category_counts.get(cat, 0),
                    "passed": None,
                    "remaining": None,
                    "pass_rate_percent": None,
                }
                for cat in ALL_CATEGORIES
            },
        }
        return summary, []

    remaining_pool = Counter((f["file_path"], f["rule_id"]) for f in after_findings)
    applied_by_cat: Counter = Counter()
    passed_by_cat: Counter = Counter()
    remaining_by_cat: Counter = Counter()
    remaining_findings: List[Dict[str, Any]] = []
    not_applied_count = 0

    for f in before_findings:
        key = (f["file_path"], f["rule_id"])
        if f.get("patch_applied") is False:
            f["rescan_status"] = "NOT_APPLIED"
            not_applied_count += 1
            if remaining_pool[key] > 0:
                remaining_pool[key] -= 1
            continue

        applied_by_cat[f["category"]] += 1
        if remaining_pool[key] > 0:
            remaining_pool[key] -= 1
            f["rescan_status"] = "FAILED_STILL_PRESENT"
            remaining_by_cat[f["category"]] += 1
            remaining_findings.append(f)
        else:
            f["rescan_status"] = "PASSED_RESCAN"
            passed_by_cat[f["category"]] += 1

    # Track newly introduced findings in after_findings not present before remediation
    new_pool = Counter(remaining_pool)
    new_after_findings: List[Dict[str, Any]] = []
    for af in after_findings:
        key = (af["file_path"], af["rule_id"])
        if new_pool[key] > 0:
            new_pool[key] -= 1
            new_after_findings.append(
                {
                    "rule_id": af["rule_id"],
                    "rule_name": af.get("rule_name", ""),
                    "file_path": af["file_path"],
                    "line_start": af.get("line_start", 0),
                    "category": af.get("category", CAT_OTHER),
                }
            )

    total_before = len(before_findings)
    total_applied = sum(applied_by_cat.values())
    passed_count = sum(passed_by_cat.values())
    pass_rate = round((passed_count / total_applied * 100), 2) if total_applied > 0 else 0.0

    by_category = {}
    for cat in ALL_CATEGORIES:
        b = category_counts.get(cat, 0)
        a = applied_by_cat.get(cat, 0)
        p = passed_by_cat.get(cat, 0)
        r = remaining_by_cat.get(cat, 0)
        by_category[cat] = {
            "before": b,
            "applied": a,
            "passed": p,
            "remaining": r,
            "pass_rate_percent": round((p / a * 100), 2) if a > 0 else None,
        }

    summary = {
        "repo_id": repo_id,
        "mode": "verify",
        "timestamp": timestamp,
        "total_before": total_before,
        "total_after": len(after_findings),
        "total_applied_and_rescanned": total_applied,
        "not_applied_count": not_applied_count,
        "passed_rescan_count": passed_count,
        "remaining_count": total_applied - passed_count,
        "new_after_count": len(new_after_findings),
        "new_after_findings": new_after_findings,
        "rescan_pass_rate_percent": pass_rate,
        "by_category": by_category,
    }
    return summary, remaining_findings


def _short_snippet(code: str, max_len: int = 120) -> str:
    compact = " ".join(code.split()).replace("|", "\\|").replace("`", "'")
    if len(compact) <= max_len:
        return compact
    return compact[: max_len - 3] + "..."


def _short_suggestion(text: str, max_len: int = 160) -> str:
    compact = " ".join((text or "").split()).replace("|", "\\|").replace("`", "'")
    if not compact:
        return "-"
    if len(compact) <= max_len:
        return compact
    return compact[: max_len - 3] + "..."


def _format_remediation_source(status: str, provider: str = "") -> str:
    prov = (provider or "").lower()
    if status.startswith("LLM_API_ERROR"):
        if prov == "github":
            return "Lỗi gọi GitHub Models API"
        return "Lỗi gọi LLM API"
    if status == "LLM_API_SUCCESS":
        if prov == "github":
            return "GitHub Models AI"
        return "LLM AI"
    mapping = {
        "NO_API_KEY": "Chưa có Token/API Key",
        "SKIPPED_NO_API_KEY": "Chưa có Token/API Key",
        "LLM_DISABLED": "Đã tắt AI",
        "LLM_BUDGET_REACHED": "Vượt giới hạn gọi AI",
        "LLM_PARSE_ERROR": "Lỗi định dạng phản hồi AI",
        "LLM_SYNTAX_INVALID": "Bản vá lỗi cú pháp (đã hoàn tác)",
    }
    return mapping.get(status, status)


def _format_rescan_status(status: str) -> str:
    mapping = {
        "PASSED_RESCAN": "Đạt quét lại",
        "FAILED_STILL_PRESENT": "Chưa khắc phục",
        "NOT_APPLIED": "Không áp dụng được",
    }
    return mapping.get(status, status)


def export_markdown_summary(
    findings: List[Dict[str, Any]],
    metrics: Dict[str, Any],
    remaining_findings: List[Dict[str, Any]],
    out_md: str,
) -> None:
    """Write a thesis-ready Markdown report with category stats, rule stats, and findings."""
    is_verify = metrics.get("mode") == "verify"
    total_before = metrics["total_before"]
    scope = metrics.get("scan_scope") or {}
    tool_meta = metrics.get("tool_metadata") or {}
    has_any_scope = scope.get("has_any_scope", True)
    iac_files = scope.get("iac_files_scanned")
    ext_files = scope.get("extended_files_scanned", 0)
    out_of_scope = scope.get("out_of_scope_files")

    if total_before == 0 and not has_any_scope:
        status_label = f"NGOÀI PHẠM VI QUÉT (0 tệp hỗ trợ; {out_of_scope if out_of_scope is not None else '?'} tệp ngoài phạm vi)"
    elif total_before == 0:
        status_label = f"KHÔNG PHÁT HIỆN LỖI (0 lỗi | {iac_files} tệp IaC, {ext_files} tệp mã nguồn/cấu hình)"
    else:
        status_label = f"PHÁT HIỆN {total_before} LỖI BẢO MẬT"

    project_name = metrics.get("project_name") or metrics["repo_id"]
    lines = [
        "# Báo cáo: Quét lỗi cấu hình bảo mật trong mã hạ tầng của đồ án sinh viên và sinh gợi ý khắc phục",
        "",
        f"- **Tên sản phẩm / dự án được quét:** **`{project_name}`**",
        f"- **Kết quả quét:** **`{status_label}`**",
        f"- **Mã dự án (`repo_id`):** `{metrics['repo_id']}`",
        f"- **Chế độ chạy:** `{'Kiểm chứng trước/sau' if is_verify else 'Quét đánh giá'}`",
        f"- **Thời gian:** `{metrics['timestamp']}`",
    ]
    if tool_meta:
        lines.append(
            f"- **Phiên bản công cụ & mô hình:** `Checkov {tool_meta.get('checkov_version', 'unknown')}` | "
            f"`Gitleaks {tool_meta.get('gitleaks_version', 'N/A')}` | "
            f"`LLM: {tool_meta.get('llm_model', 'none')}`"
        )
    if scope:
        scope_text = f"`{iac_files}` tệp IaC (`{scope.get('passed_checks', 0)}` đạt, `{scope.get('failed_checks', 0)}` vi phạm) | `{ext_files}` tệp mã nguồn/cấu hình mở rộng"
        if out_of_scope is not None:
            scope_text += f" | `{out_of_scope}` tệp khác"
        lines.append(f"- **Phạm vi tệp quét:** {scope_text}")

    lines.append(f"- **Tổng phát hiện ban đầu:** `{total_before}`")
    if is_verify:
        lines.extend(
            [
                f"- **Tổng phát hiện sau sửa:** `{metrics['total_after']}`",
                f"- **Số lỗi đã áp dụng sửa & quét lại hợp lệ:** `{metrics['total_applied_and_rescanned']}` (không áp dụng được: `{metrics.get('not_applied_count', 0)}`)",
                f"- **Số lỗi vượt quét lại:** `{metrics['passed_rescan_count']}`",
                f"- **Số lỗi còn tồn tại:** `{metrics['remaining_count']}`",
                f"- **Cảnh báo mới phát sinh sau sửa:** `{metrics.get('new_after_count', 0)}`",
                f"- **Tỷ lệ vượt quét lại:** **`{metrics['rescan_pass_rate_percent']}%`**",
            ]
        )
    else:
        lines.append(
            "- **Tỷ lệ vượt quét lại:** `Chưa có (chế độ quét đơn lẻ — chưa quét lại sau sửa)`"
        )

    lines.extend(["", "## 1. Bảng thống kê lỗi cấu hình theo loại", ""])
    if is_verify:
        lines.append("| Nhóm lỗi | Số lượng ban đầu | Tỷ lệ (%) | Vượt quét lại | Còn tồn tại | Tỷ lệ vượt (%) |")
        lines.append("|---|---:|---:|---:|---:|---:|")
    else:
        lines.append("| Nhóm lỗi | Số lượng | Tỷ lệ (%) |")
        lines.append("|---|---:|---:|")

    for cat in ALL_CATEGORIES:
        stat = metrics["by_category"].get(cat, {})
        cnt = stat.get("before", 0)
        share = round((cnt / total_before * 100), 2) if total_before > 0 else 0.0
        if is_verify:
            p = stat.get("passed", 0)
            r = stat.get("remaining", 0)
            pr = f"{stat['pass_rate_percent']}%" if stat.get("pass_rate_percent") is not None else "N/A"
            lines.append(f"| {cat} | {cnt} | {share}% | {p} | {r} | {pr} |")
        else:
            lines.append(f"| {cat} | {cnt} | {share}% |")

    # Group by (tool, rule_id, category, rule_name)
    rule_groups: Dict[Tuple[str, str, str, str], List[Dict[str, Any]]] = defaultdict(list)
    for f in findings:
        rule_groups[(f["tool"], f["rule_id"], f["category"], f.get("rule_name", ""))].append(f)

    lines.extend(["", "## 2. Bảng thống kê theo quy tắc kiểm tra", ""])
    if not findings:
        lines.append("*Không có lỗi nào được phát hiện.*")
    else:
        if is_verify:
            lines.append("| Công cụ | Mã quy tắc | Nhóm lỗi | Mô tả | Số lượng | Vượt quét lại |")
            lines.append("|---|---|---|---|---:|---:|")
        else:
            lines.append("| Công cụ | Mã quy tắc | Nhóm lỗi | Mô tả | Số lượng |")
            lines.append("|---|---|---|---|---:|")

        for (tool, rule_id, cat, rule_name), items in sorted(
            rule_groups.items(), key=lambda kv: (-len(kv[1]), kv[0][1])
        ):
            desc = translate_rule_name(rule_id, rule_name).replace("|", "\\|")
            if is_verify:
                passed_cnt = sum(1 for x in items if x.get("rescan_status") == "PASSED_RESCAN")
                lines.append(f"| {tool} | `{rule_id}` | {cat} | {desc} | {len(items)} | {passed_cnt}/{len(items)} |")
            else:
                lines.append(f"| {tool} | `{rule_id}` | {cat} | {desc} | {len(items)} |")

    lines.extend(["", "## 3. Chi tiết phát hiện & Gợi ý khắc phục (đã ẩn danh)", ""])
    if not findings:
        lines.append("*Không có lỗi cấu hình bảo mật hay bí mật lộ nào được phát hiện.*")
    else:
        if is_verify:
            lines.append("| ID | Công cụ | Nhóm lỗi | Quy tắc | Tệp & Dòng | Trạng thái quét lại | Nguồn gợi ý | Tóm tắt gợi ý | Mã đã làm sạch |")
            lines.append("|---|---|---|---|---|---|---|---|---|")
        else:
            lines.append("| ID | Công cụ | Nhóm lỗi | Quy tắc | Tệp & Dòng | Nguồn gợi ý | Tóm tắt gợi ý | Mã đã làm sạch |")
            lines.append("|---|---|---|---|---|---|---|---|")

        for f in findings:
            rem = f.get("remediation", {})
            status = _format_remediation_source(rem.get("status", "N/A"), rem.get("provider", ""))
            suggestion = _short_suggestion(rem.get("suggestion", ""))
            snippet = _short_snippet(f.get("sanitized_code", ""))
            loc = f"`{f['file_path']}:{f['line_start']}`"
            if is_verify:
                rescan_st = _format_rescan_status(f.get("rescan_status", "N/A"))
                lines.append(
                    f"| `{f['finding_id']}` | {f['tool']} | {f['category']} | `{f['rule_id']}` | {loc} | {rescan_st} | {status} | {suggestion} | `{snippet}` |"
                )
            else:
                lines.append(
                    f"| `{f['finding_id']}` | {f['tool']} | {f['category']} | `{f['rule_id']}` | {loc} | {status} | {suggestion} | `{snippet}` |"
                )

    if is_verify and remaining_findings:
        lines.extend(["", "## 4. Các lỗi chưa vượt qua lần quét lại", ""])
        lines.append("| ID | Quy tắc | Tệp & Dòng | Mô tả |")
        lines.append("|---|---|---|---|")
        for rf in remaining_findings:
            desc = translate_rule_name(rf["rule_id"], rf.get("rule_name", "")).replace("|", "\\|")
            lines.append(f"| `{rf['finding_id']}` | `{rf['rule_id']}` | `{rf['file_path']}:{rf['line_start']}` | {desc} |")

    new_after = metrics.get("new_after_findings") or []
    if is_verify and new_after:
        lines.extend(["", "## 5. Cảnh báo mới phát sinh sau khi sửa", ""])
        lines.append("| Quy tắc | Nhóm lỗi | Tệp & Dòng | Mô tả |")
        lines.append("|---|---|---|---|")
        for nf in new_after:
            desc = translate_rule_name(nf["rule_id"], nf.get("rule_name", "")).replace("|", "\\|")
            lines.append(f"| `{nf['rule_id']}` | {nf['category']} | `{nf['file_path']}:{nf['line_start']}` | {desc} |")

    with open(out_md, "w", encoding="utf-8") as fp:
        fp.write("\n".join(lines) + "\n")


def aggregate_reports(input_dir: str, out_json: str, out_md: str) -> None:
    """Aggregate multiple per-repo JSON reports into cross-project thesis statistics."""
    pattern = os.path.join(input_dir, "*.json")
    files = sorted(
        p for p in glob.glob(pattern)
        if os.path.basename(p) not in {
            "checkov_before.json",
            "checkov_after.json",
            "gitleaks_before.json",
            "gitleaks_after.json",
            "normalized_remediation_report.json",
            os.path.basename(out_json),
        }
    )

    repos = []
    cat_before: Counter = Counter()
    cat_passed: Counter = Counter()
    rule_counts: Counter = Counter()
    total_before = 0
    total_passed = 0
    verified_before = 0

    for path in files:
        data = _load_json_safe(path)
        if not isinstance(data, dict) or "summary_metrics" not in data:
            continue
        sm = data["summary_metrics"]
        repo_id = sm.get("repo_id", os.path.basename(path))
        repos.append(sm)
        total_before += sm.get("total_before", 0)
        if sm.get("mode") == "verify" and sm.get("passed_rescan_count") is not None:
            verified_before += sm.get("total_before", 0)
            total_passed += sm.get("passed_rescan_count", 0)
        for cat in ALL_CATEGORIES:
            cstat = sm.get("by_category", {}).get(cat, {})
            cat_before[cat] += cstat.get("before", 0)
            if cstat.get("passed") is not None:
                cat_passed[cat] += cstat.get("passed", 0)
        for f in data.get("findings", []):
            rule_counts[(f.get("tool", ""), f.get("rule_id", ""), f.get("category", ""))] += 1

    overall_pass_rate = round((total_passed / verified_before * 100), 2) if verified_before > 0 else None
    agg_payload = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "repo_count": len(repos),
        "total_findings": total_before,
        "verified_findings": verified_before,
        "passed_rescan_count": total_passed if verified_before > 0 else None,
        "overall_rescan_pass_rate_percent": overall_pass_rate,
        "by_category": {
            cat: {
                "count": cat_before[cat],
                "share_percent": round((cat_before[cat] / total_before * 100), 2) if total_before > 0 else 0.0,
                "passed_rescan": cat_passed[cat] if verified_before > 0 else None,
            }
            for cat in ALL_CATEGORIES
        },
        "repos": repos,
    }
    with open(out_json, "w", encoding="utf-8") as f:
        json.dump(agg_payload, f, ensure_ascii=False, indent=2)

    lines = [
        "# Thống kê Tổng hợp Nhiều Đồ án Sinh viên (Đã ẩn danh)",
        "",
        f"- **Số lượng đồ án đã quét:** `{len(repos)}`",
        f"- **Tổng số lỗi phát hiện:** `{total_before}`",
        f"- **Tỷ lệ vượt quét lại (trên tập có kiểm chứng):** `{f'{overall_pass_rate}%' if overall_pass_rate is not None else 'N/A'}`",
        "",
        "## 1. Thống kê theo loại lỗi trên toàn bộ tập đồ án",
        "",
        "| Nhóm lỗi | Số lượng | Tỷ lệ (%) |",
        "|---|---:|---:|",
    ]
    for cat in ALL_CATEGORIES:
        cnt = cat_before[cat]
        share = round((cnt / total_before * 100), 2) if total_before > 0 else 0.0
        lines.append(f"| {cat} | {cnt} | {share}% |")

    lines.extend(["", "## 2. Thống kê theo từng đồ án (`repo_id`)", "", "| Repo ID | Chế độ | Số lỗi (Before) | Vượt quét lại | Tỷ lệ vượt |", "|---|---|---:|---:|---:|"])
    for r in repos:
        pr = f"{r['rescan_pass_rate_percent']}%" if r.get("rescan_pass_rate_percent") is not None else "N/A"
        pc = r.get("passed_rescan_count") if r.get("passed_rescan_count") is not None else "-"
        lines.append(f"| `{r['repo_id']}` | `{r.get('mode', 'scan')}` | {r.get('total_before', 0)} | {pc} | {pr} |")

    lines.extend(["", "## 3. Top quy tắc vi phạm phổ biến", "", "| Công cụ | Mã quy tắc | Nhóm lỗi | Số lượt vi phạm |", "|---|---|---|---:|"])
    for (tool, rule_id, cat), cnt in rule_counts.most_common(20):
        lines.append(f"| {tool} | `{rule_id}` | {cat} | {cnt} |")

    with open(out_md, "w", encoding="utf-8") as fp:
        fp.write("\n".join(lines) + "\n")
    print(f"[OK] Da tong hop {len(repos)} do an | Tong loi: {total_before}")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="IaC Security Remediation & Verification Pipeline")
    parser.add_argument("--mode", choices=["auto", "scan", "verify", "aggregate"], default="auto")
    parser.add_argument("--repo-id", default="PROJECT_SCAN")
    parser.add_argument("--checkov-before", default="reports/raw/checkov_before.json")
    parser.add_argument("--gitleaks-before", default="reports/raw/gitleaks_before.json")
    parser.add_argument("--prowler-before", default="reports/raw/prowler_before.json")
    parser.add_argument("--checkov-after", default="reports/raw/checkov_after.json")
    parser.add_argument("--gitleaks-after", default="reports/raw/gitleaks_after.json")
    parser.add_argument("--prowler-after", default="reports/raw/prowler_after.json")
    parser.add_argument("--strip-before-prefix", action="append", default=[])
    parser.add_argument("--strip-after-prefix", action="append", default=[])
    parser.add_argument(
        "--llm-provider",
        choices=["auto", "gemini", "groq", "openrouter", "openai", "github", "none"],
        default="auto",
    )
    parser.add_argument("--llm-model", default="", help="Preferred model name (e.g. openai/gpt-4o-mini)")
    parser.add_argument("--max-llm-calls", type=int, default=30)
    parser.add_argument("--out-json", default="reports/normalized_remediation_report.json")
    parser.add_argument("--out-md", default="reports/SUMMARY_REPORT.md")
    parser.add_argument("--source-dir", default="", help="Optional source directory for out-of-scope file stats")
    parser.add_argument("--project-name", default="", help="Human-readable scanned project/product name")
    parser.add_argument("--after-dir", default="", help="Optional patched directory for extended verify scanning")
    parser.add_argument("--aggregate-dir", default="reports/repos")
    return parser.parse_args()


def main() -> None:
    args = parse_args()
    os.makedirs(os.path.dirname(args.out_json) or ".", exist_ok=True)
    os.makedirs(os.path.dirname(args.out_md) or ".", exist_ok=True)

    if args.mode == "aggregate":
        aggregate_reports(args.aggregate_dir, args.out_json, args.out_md)
        return

    mode = args.mode
    if mode == "auto":
        has_after = (
            has_valid_scan_payload(args.checkov_after)
            or has_valid_scan_payload(args.gitleaks_after)
            or has_valid_scan_payload(args.prowler_after)
        )
        mode = "verify" if has_after else "scan"

    before_findings = normalize_findings(
        args.checkov_before,
        args.gitleaks_before,
        repo_id=args.repo_id,
        strip_prefixes=args.strip_before_prefix,
        prowler_path=args.prowler_before,
    )

    ext_scanned_files = 0
    if args.source_dir and os.path.isdir(args.source_dir):
        seen_ext = {(f["repo_id"], f["file_path"], f["rule_id"], f["line_start"]) for f in before_findings}
        ext_findings, ext_scanned_files = scan_extended_files(args.source_dir, args.repo_id, seen_keys=seen_ext)
        before_findings.extend(ext_findings)

    cache: Dict[Tuple[str, str], Dict[str, str]] = {}
    llm_budget = [args.max_llm_calls] if args.max_llm_calls > 0 else None
    if args.llm_model:
        os.environ["LLM_MODEL"] = args.llm_model
    for item in before_findings:
        item["remediation"] = generate_remediation(
            item,
            llm_provider=args.llm_provider,
            cache=cache,
            llm_budget=llm_budget,
            preferred_model=args.llm_model or None,
        )

    after_findings: Optional[List[Dict[str, Any]]] = None
    if mode == "verify":
        after_findings = normalize_findings(
            args.checkov_after,
            args.gitleaks_after,
            repo_id=args.repo_id,
            strip_prefixes=args.strip_after_prefix,
            prowler_path=args.prowler_after,
        )
        if args.after_dir and os.path.isdir(args.after_dir):
            seen_after = {(f["repo_id"], f["file_path"], f["rule_id"], f["line_start"]) for f in after_findings}
            ext_after, _ = scan_extended_files(args.after_dir, args.repo_id, seen_keys=seen_after)
            after_findings.extend(ext_after)

    metrics, remaining_findings = verify_rescan(before_findings, after_findings, repo_id=args.repo_id)
    project_name = args.project_name.strip()
    if not project_name:
        if args.source_dir:
            project_name = os.path.basename(os.path.abspath(args.source_dir)) or args.repo_id
        else:
            project_name = args.repo_id
    metrics["project_name"] = project_name
    metrics["tool_metadata"] = collect_tool_metadata(args.checkov_before, llm_provider=args.llm_provider)
    metrics["scan_scope"] = summarize_scan_scope(
        args.checkov_before,
        source_dir=args.source_dir or None,
        extended_files_scanned=ext_scanned_files,
    )

    payload = {
        "summary_metrics": metrics,
        "findings": before_findings,
    }
    with open(args.out_json, "w", encoding="utf-8") as f:
        json.dump(payload, f, ensure_ascii=False, indent=2)

    export_markdown_summary(before_findings, metrics, remaining_findings, args.out_md)

    total = len(before_findings)
    has_any_scope = metrics["scan_scope"]["has_any_scope"]
    iac_files = metrics["scan_scope"]["iac_files_scanned"]
    ext_files = metrics["scan_scope"]["extended_files_scanned"]
    passed_checks = metrics["scan_scope"]["passed_checks"]
    out_of_scope = metrics["scan_scope"]["out_of_scope_files"]
    print("----------------------------------------------------------------------------")
    if total == 0 and not has_any_scope:
        print(f"[KET QUA] [{args.repo_id}] NGOAI PHAM VI QUET (0 tep ho tro; {out_of_scope if out_of_scope is not None else '?'} tep khac)")
    elif total == 0:
        print(f"[KET QUA] [{args.repo_id}] KHONG PHAT HIEN LOI (0 loi | {iac_files} tep IaC [{passed_checks} dat], {ext_files} tep ma nguon/cau hinh)")
    else:
        print(f"[KET QUA] [{args.repo_id}] PHAT HIEN {total} LOI BAO MAT ({iac_files} tep IaC, {ext_files} tep ma nguon/cau hinh)")
        for cat in ALL_CATEGORIES:
            cnt = metrics["by_category"].get(cat, {}).get("before", 0)
            print(f"  - {cat}: {cnt} loi")
    if mode == "verify":
        print(
            f"[KIEM CHUNG] Vuot quet lai: {metrics['passed_rescan_count']}/{total} "
            f"({metrics['rescan_pass_rate_percent']}%) | Canh bao moi: {metrics.get('new_after_count', 0)}"
        )
    print("----------------------------------------------------------------------------")


if __name__ == "__main__":
    main()
