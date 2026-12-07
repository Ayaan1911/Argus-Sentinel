"""Every image a Compose file pulls, and every Dockerfile base, is pinned by digest (audit N-13, SC-3)."""
import re
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
COMPOSE_FILES = sorted(ROOT.glob("docker-compose*.yml"))
DIGEST = re.compile(r"@sha256:[0-9a-f]{64}$")


class _Loader(yaml.SafeLoader):
    """Compose's own tags (!override, !reset) mean nothing here; read their values."""


def _tagged(loader, suffix, node):
    if isinstance(node, yaml.SequenceNode):
        return loader.construct_sequence(node, deep=True)
    if isinstance(node, yaml.MappingNode):
        return loader.construct_mapping(node, deep=True)
    return loader.construct_scalar(node)


_Loader.add_multi_constructor("!", _tagged)


def _images(path: Path):
    for name, service in (yaml.load(path.read_text(encoding="utf-8"), Loader=_Loader).get("services") or {}).items():
        image = service.get("image")
        if image and "build" not in service:  # an image built from this repo has no registry digest
            yield name, image


def test_there_are_compose_files_and_images_to_check():
    assert len(COMPOSE_FILES) >= 4
    assert sum(len(list(_images(p))) for p in COMPOSE_FILES) >= 5


@pytest.mark.parametrize("path", COMPOSE_FILES, ids=lambda p: p.name)
def test_compose_images_are_pinned_by_digest(path):
    unpinned = [(n, i) for n, i in _images(path) if not DIGEST.search(i)]
    assert not unpinned, f"{path.name}: pin by digest (docker buildx imagetools inspect <image>): {unpinned}"


def test_dockerfile_bases_are_pinned_by_digest():
    froms = [(p.relative_to(ROOT).as_posix(), l.split()[1]) for p in ROOT.glob("*/Dockerfile*")
             for l in p.read_text(encoding="utf-8").splitlines() if l.startswith("FROM ")]
    stages = {l.split()[-1] for p in ROOT.glob("*/Dockerfile*") for l in p.read_text(encoding="utf-8").splitlines()
              if l.startswith("FROM ") and " AS " in l.upper()}
    unpinned = [(f, i) for f, i in froms if not DIGEST.search(i) and i not in stages]
    assert len(froms) >= 7 and not unpinned, unpinned


def test_the_test_postgres_image_is_the_stacks_pinned_db_image():
    """conftest's throwaway Postgres reads the db image from docker-compose.yml: one reference, which Dependabot updates."""
    from tests.conftest import postgres_test_image

    compose = yaml.load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"), Loader=_Loader)
    assert postgres_test_image() == compose["services"]["db"]["image"]
    assert DIGEST.search(postgres_test_image())


def test_check_scripts_default_images_are_pinned_and_match_the_backend_base():
    """scripts/check_frontend_image.py runs a stub upstream in `python:3.11-slim`: same digest as backend/Dockerfile."""
    script = (ROOT / "scripts" / "check_frontend_image.py").read_text(encoding="utf-8")
    m = re.search(r'"--upstream-image",\s*default="([^"]+)"', script)
    assert m, "the --upstream-image default moved; update this test"
    base = re.search(r"^FROM (python:\S+)", (ROOT / "backend" / "Dockerfile").read_text(encoding="utf-8"), re.M).group(1)
    assert DIGEST.search(m.group(1)) and m.group(1) == base
