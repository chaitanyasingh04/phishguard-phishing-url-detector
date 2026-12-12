import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture(scope="session")
def trained_model(tmp_path_factory):
    """Generate synthetic data and train a throwaway model for API tests."""
    d = tmp_path_factory.mktemp("model")
    data = d / "urls.csv"
    subprocess.run([sys.executable, str(ROOT / "scripts/make_sample_data.py"),
                    "--n", "600", "--out", str(data)], check=True, cwd=ROOT)
    from phishdetect.train import train
    train(data, d / "model.joblib")
    return d / "model.joblib"
