from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = Path(os.getenv("SIM_DATA_DIR", str(BASE_DIR / "data")))
SCENARIOS_DIR = Path(os.getenv("SIM_SCENARIOS_DIR", str(BASE_DIR / "scenarios")))

SUPPORTED_REGIONS = [
    {"code": "us-east-1", "name": "US East (N. Virginia)"},
    {"code": "us-east-2", "name": "US East (Ohio)"},
    {"code": "us-west-1", "name": "US West (N. California)"},
    {"code": "us-west-2", "name": "US West (Oregon)"},
    {"code": "eu-west-1", "name": "Europe (Ireland)"},
    {"code": "eu-central-1", "name": "Europe (Frankfurt)"},
    {"code": "eu-north-1", "name": "Europe (Stockholm)"},
    {"code": "ap-southeast-1", "name": "Asia Pacific (Singapore)"},
    {"code": "ap-northeast-1", "name": "Asia Pacific (Tokyo)"},
]

CURATED_AMIS = [
    {
        "imageId": "ami-0c55b159cbfafe1f0",
        "name": "Amazon Linux 2023 AMI 2023.6.x86_64",
        "platform": "Linux/UNIX",
        "architecture": "x86_64",
        "description": "Amazon Linux 2023 Standard (simulated)",
    },
    {
        "imageId": "ami-080e1f13689e07408",
        "name": "Ubuntu Server 24.04 LTS (HVM)",
        "platform": "Linux/UNIX",
        "architecture": "x86_64",
        "description": "Ubuntu 24.04 LTS Noble (simulated)",
    },
    {
        "imageId": "ami-0a3c3a20c09d6f377",
        "name": "Amazon Linux 2 Kernel 5.10 (HVM)",
        "platform": "Linux/UNIX",
        "architecture": "x86_64",
        "description": "Amazon Linux 2 LTS (simulated)",
    },
]

INSTANCE_TYPES = [
    "t3.nano",
    "t3.micro",
    "t3.small",
    "t3.medium",
    "t3.large",
    "m6i.large",
    "c6i.large",
]


@dataclass
class Settings:
    host: str = os.getenv("SIM_HOST", "127.0.0.1")
    port: int = int(os.getenv("SIM_PORT", "8000"))
    moto_url: str = os.getenv("MOTO_URL", "http://127.0.0.1:5000")
    account_id: str = os.getenv("AWS_ACCOUNT_ID", "123456789012")
    default_region: str = os.getenv("AWS_DEFAULT_REGION", "us-east-1")
    access_key: str = os.getenv("SIM_AWS_ACCESS_KEY_ID", "test")
    secret_key: str = os.getenv("SIM_AWS_SECRET_ACCESS_KEY", "test")
    sqlite_path: Path = field(
        default_factory=lambda: Path(os.getenv("SIM_SQLITE_PATH", str(DATA_DIR / "simulator.db")))
    )
    public_endpoint_url: str = os.getenv("SIM_PUBLIC_ENDPOINT_URL", "http://127.0.0.1:8000")
    cloudshell_docker_container: str = os.getenv("CLOUDSHELL_CONTAINER", "")
    seed_baseline_on_start: bool = os.getenv("SIM_SEED_BASELINE", "true").lower() in ("1", "true", "yes")

    @property
    def root_arn(self) -> str:
        return f"arn:aws:iam::{self.account_id}:root"


settings = Settings()
