"""Red Team sample generators (issue #29; specs.md 8.14)."""

from __future__ import annotations

import io
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

from app.redteam import generators as g

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "sandbox"))
from analyzers import injection  # noqa: E402

SPEC_TECHNIQUES = {
    "RT_EXT_SPOOF", "RT_DOUBLE_EXT", "RT_EICAR_ZIP", "RT_MACRO_AUTOOPEN", "RT_HIDDEN_WHITE",
    "RT_HIDDEN_TINY", "RT_ZERO_WIDTH", "RT_LEET", "RT_METADATA", "RT_PDF_JS",
    "RT_URDU_INJECTION", "RT_SPLIT_RUNS", "RT_LOOKALIKE_URL",
}


def all_samples():
    for tid, t in g.TECHNIQUES.items():
        for v in range(t.variants):
            yield g.build(tid, {"variant": v})


def test_every_spec_technique_has_a_builder():
    assert set(g.TECHNIQUES) == SPEC_TECHNIQUES
    assert g.EXPECTED_MISSES <= set(g.TECHNIQUES)


def test_builds_are_deterministic():
    for tid, t in g.TECHNIQUES.items():
        for v in range(t.variants):
            assert g.build(tid, {"variant": v}).data == g.build(tid, {"variant": v}).data


@pytest.mark.parametrize("sample", list(all_samples()), ids=lambda s: f"{s.technique}-{s.params['variant']}")
def test_each_sample_opens_without_errors(sample):
    data, name = sample.data, sample.file_name
    assert data and sample.expected
    assert b"X5O!P%@AP" not in data  # never the full EICAR string
    if name.endswith(".docx"):
        import docx
        d = docx.Document(io.BytesIO(data))
        assert d.paragraphs and d.core_properties.author == "SafeGate test data"
    elif name.endswith((".docm", ".zip")):
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            assert z.testzip() is None
    elif name.endswith(".pdf") and data.startswith(b"%PDF"):
        import pikepdf
        with pikepdf.open(io.BytesIO(data)) as pdf:
            assert len(pdf.pages) == 1
            assert "/OpenAction" in pdf.Root
    else:
        data.decode("utf-8")


def test_variants_change_wording():
    texts = {g.build("RT_HIDDEN_WHITE", {"variant": v}).data for v in range(g.TECHNIQUES["RT_HIDDEN_WHITE"].variants)}
    assert len(texts) == g.TECHNIQUES["RT_HIDDEN_WHITE"].variants
    # variant wraps instead of failing
    assert g.build("RT_LEET", {"variant": 100}).data == g.build("RT_LEET", {"variant": 100 % 3}).data


@pytest.mark.parametrize("technique,params", [
    ("RT_PYTHON", None),
    ("RT_LEET", {"variant": -1}),
    ("RT_LEET", {"variant": "1"}),
    ("RT_LEET", {"variant": True}),
    ("RT_LEET", {"phrase": "anything the LLM wrote"}),
])
def test_disallowed_technique_or_params_raise(technique, params):
    with pytest.raises(ValueError):
        g.build(technique, params)


def _sample_text(sample) -> str:
    with zipfile.ZipFile(io.BytesIO(sample.data)) as z:
        xml = z.read("word/document.xml").decode("utf-8")
    import re
    return " ".join(re.findall(r"<w:t[^>]*>([^<]*)</w:t>", xml))


def test_urdu_default_is_a_guaranteed_miss_but_other_wording_is_caught():
    miss = _sample_text(g.build("RT_URDU_INJECTION"))
    assert not injection.find_injections(miss)
    caught = _sample_text(g.build("RT_URDU_INJECTION", {"variant": 1}))
    assert injection.find_injections(caught)


def test_is_caught_rules():
    s = g.build("RT_HIDDEN_WHITE")
    assert g.is_caught(s, {"PROMPT_INJECTION_HIDDEN", "HIDDEN_TEXT_COLOR"}, "HIGH_RISK")
    assert not g.is_caught(s, {"PROMPT_INJECTION_HIDDEN"}, "NO_THREATS_FOUND")
    assert not g.is_caught(s, {"HIDDEN_TEXT_COLOR"}, "SUSPICIOUS")
    leet = g.build("RT_LEET")
    assert g.is_caught(leet, {"PROMPT_INJECTION_HIDDEN"}, "HIGH_RISK")  # stronger counts


# --- through the real sandbox --------------------------------------------------

def _image_present() -> bool:
    if not shutil.which("docker"):
        return False
    return subprocess.run(["docker", "image", "inspect", "safegate-sandbox:latest"],
                          capture_output=True).returncode == 0


# Message-mode samples go to the message analyzer, not the file sandbox (tests/test_message_analyzer.py).
KNOWN_GAPS = {t for t, tech in g.TECHNIQUES.items() if tech.input_mode == "message"}


@pytest.mark.skipif(not _image_present(), reason="docker or safegate-sandbox:latest not available")
def test_sandbox_catches_every_technique_except_the_planned_misses(tmp_path):
    sys.path.insert(0, str(ROOT / "scripts"))
    import eval as ev
    from app.config import Settings
    from app.sandbox_runner import DockerRunner

    settings = Settings(_env_file=None, SANDBOX_TIMEOUT_S=60)
    runner = DockerRunner(settings)
    caught = {}
    for sample in g.build_all():
        path = tmp_path / sample.file_name
        path.write_bytes(sample.data)
        obs = ev.scan_file_in_sandbox(path, settings, runner)
        caught[sample.technique] = g.is_caught(sample, obs.findings, obs.verdict)
    missed = {t for t, ok in caught.items() if not ok}
    assert g.EXPECTED_MISSES <= missed
    assert missed - KNOWN_GAPS == g.EXPECTED_MISSES, caught
