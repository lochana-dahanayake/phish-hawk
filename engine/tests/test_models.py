"""Checks that the real, released models load and work with the installed library versions.
Skipped when the models are not there; CI downloads them first."""
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from phishhawk.engine import Engine  # noqa: E402

pytestmark = pytest.mark.skipif(not (ROOT / "models" / "text_onnx" / "model.onnx").exists() or not (ROOT / "models" / "url_model.joblib").exists(),
                                reason="models not downloaded (python download_models.py)")


@pytest.fixture(scope="module")
def engine():
    return Engine()


def test_both_models_load(engine):
    assert engine.load_errors == {}
    assert engine.text_model is not None and engine.url_model is not None


def test_language_model_tells_a_scam_from_ordinary_mail(engine):
    scam = "Dear customer, your mailbox will be suspended today. Confirm your password now to keep your account active: http://mail-renew.top/a"
    chat = "Hi Tom, thanks for lunch yesterday. Shall we meet again on Friday at the usual place? I can bring the photos from the trip."
    assert engine.analyze(scam)["text_probability"] > 0.8
    assert engine.analyze(chat)["text_probability"] < 0.2


def test_link_model_without_scikit_learn_gives_the_same_answers(tmp_path):
    from phishhawk.url_model import PlainUrlModel, SklearnUrlModel
    from train.export_url import export

    urls = ["https://github.com/login", "http://paypa1-resolution-center.com/signin?cmd=_login-run", "http://192.168.4.7/a", "x", "",
            "https://b\u00fccher.example/stra\u00dfe", "http://\u043f\u0440\u0438\u043c\u0435\u0440.example/\U0001f600", "http://a.example/two  spaces\t\tx",
            "https://long.example/" + "abc123/" * 80]
    assert PlainUrlModel(export(tmp_path / "w.npz")).predict(urls) == pytest.approx(SklearnUrlModel().predict(urls), abs=1e-9)
