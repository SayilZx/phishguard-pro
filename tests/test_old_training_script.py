"""
The old training script must not write where the app looks for its message model, and
must not replace a model.  It is read and not imported, because it needs packages that
are stand-ins in this suite.
"""

import ast
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "train_distilbert.py"
TREE = ast.parse(SCRIPT.read_text(encoding="utf-8"))


@pytest.fixture
def prepare():
    [function] = [node for node in TREE.body
                  if isinstance(node, ast.FunctionDef) and node.name == "prepare_output_folder"]
    names = {"Path": Path}
    exec(compile(ast.Module([function], []), str(SCRIPT), "exec"), names)
    return names["prepare_output_folder"]


def test_a_new_or_empty_folder_is_used(prepare, tmp_path):
    prepare(tmp_path / "models" / "new")
    prepare(tmp_path / "models" / "new")
    assert (tmp_path / "models" / "new").is_dir()


def test_a_folder_with_a_model_is_left_alone(prepare, tmp_path):
    (tmp_path / "model.safetensors").write_text("weights")
    with pytest.raises(SystemExit):
        prepare(tmp_path)
    assert [path.name for path in tmp_path.iterdir()] == ["model.safetensors"]
    assert (tmp_path / "model.safetensors").read_text() == "weights"


def test_a_link_to_a_folder_is_refused(prepare, tmp_path):
    (tmp_path / "real").mkdir()
    (tmp_path / "link").symlink_to(tmp_path / "real")
    with pytest.raises(SystemExit):
        prepare(tmp_path / "link")


def test_the_folder_is_fixed_and_checked_before_anything_else():
    code = SCRIPT.read_text(encoding="utf-8")
    assert "settings.DISTILBERT_MODEL_PATH" not in code
    [start] = [node for node in TREE.body if isinstance(node, ast.If) and "__main__" in ast.dump(node.test)]
    assert ast.unparse(start.body[0]) == "prepare_output_folder(MODEL_SAVE)"


def test_default_place_of_the_message_model():
    """In a process of its own: the suite sets another place, and .env must not be read."""
    code = ("import dotenv; dotenv.load_dotenv = lambda *args, **kwargs: False\n"
            "from config.settings import settings; print(settings.DISTILBERT_MODEL_PATH)")
    clean = {name: value for name, value in os.environ.items() if name != "DISTILBERT_MODEL_PATH"}
    done = subprocess.run([sys.executable, "-c", code], cwd=ROOT, env=clean, capture_output=True, text=True)
    assert done.stdout.strip() == str(ROOT / "models" / "message_model_v1"), done.stderr[-300:]
