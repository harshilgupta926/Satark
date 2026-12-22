"""The hosted API deploys to Vercel from the repository root; keep its configuration honest."""
import fnmatch
import json
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_pyproject_dependencies_match_the_api_requirements_exactly():
    pyproject = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    requirements = [line.strip() for line in (ROOT / "firstlight-api-requirements.txt").read_text(encoding="utf-8").splitlines()
                    if line.strip() and not line.strip().startswith("#")]
    assert pyproject["project"]["dependencies"] == requirements
    assert pyproject["tool"]["vercel"]["entrypoint"] == "firstlight_api:app"
    assert not (ROOT / "requirements.txt").exists(), "one dependency file at the root, so Vercel cannot pick the wrong one"


def test_vercel_config_keeps_runtime_files_and_deploys_only_main_and_previews():
    config = json.loads((ROOT / "vercel.json").read_text(encoding="utf-8"))
    assert config["git"]["deploymentEnabled"] == {"*": False, "**": False, "main": True, "preview/**": True}
    pattern = config["functions"]["firstlight_api.py"]["excludeFiles"]
    globs = pattern.strip("{}").split(",")
    needed = ["satark_backend.py", "firstlight_api.py", "evidence_store.py", "integrations/native_response.py",
              "data/firstlight/attack-techniques.json", "firstlight_native_api.py", "firstlight_response_api.py"]
    for path in needed:
        assert (ROOT / path).exists(), path
        assert not any(fnmatch.fnmatch(path, g) for g in globs), f"{path} must stay in the API bundle"
