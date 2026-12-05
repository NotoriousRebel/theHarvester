import subprocess
import sys
from pathlib import Path

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / 'tools' / 'planning_repo.py'


def resolve(cwd: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run((sys.executable, str(SCRIPT), *args), cwd=cwd, capture_output=True, text=True, check=False)


@pytest.fixture
def checkout(tmp_path: Path) -> Path:
    subprocess.run(('git', 'init', '--quiet'), cwd=tmp_path, check=True)
    return tmp_path


@pytest.mark.parametrize('args', [(), ('12',), ('#12',)])
def test_unqualified_references_read_local_config_or_default(checkout: Path, args: tuple[str, ...]) -> None:
    result = resolve(checkout, *args)
    assert result.returncode == 0, result.stderr
    assert result.stdout == 'laramies/theHarvester\n'

    subprocess.run(('git', 'config', '--local', 'agentSkills.issueTracker', 'my-fork/theHarvester'), cwd=checkout, check=True)
    result = resolve(checkout, *args)
    assert result.returncode == 0, result.stderr
    assert result.stdout == 'my-fork/theHarvester\n'


@pytest.mark.parametrize(
    'reference',
    [
        'Named-Owner/Project',
        'https://github.com/Named-Owner/Project/issues/54#issuecomment-123',
        'https://github.com/Named-Owner/Project/pull/39/?tab=files',
    ],
)
def test_explicit_references_override_local_config(checkout: Path, reference: str) -> None:
    subprocess.run(('git', 'config', '--local', 'agentSkills.issueTracker', 'my-fork/theHarvester'), cwd=checkout, check=True)

    result = resolve(checkout, reference)
    assert result.returncode == 0, result.stderr
    assert result.stdout == 'Named-Owner/Project\n'


@pytest.mark.parametrize(
    'reference',
    ['https://github.com.example/owner/repo/issues/1', 'https://github.com/owner/repo/discussions/1', 'owner/repo/extra'],
)
def test_invalid_reference_does_not_fall_back(checkout: Path, reference: str) -> None:
    result = resolve(checkout, reference)
    assert result.returncode == 2
    assert result.stdout == ''
    assert 'expected an issue number' in result.stderr


def test_invalid_config_does_not_fall_back(checkout: Path) -> None:
    subprocess.run(('git', 'config', '--local', 'agentSkills.issueTracker', 'typo'), cwd=checkout, check=True)

    result = resolve(checkout)
    assert result.returncode == 2
    assert result.stdout == ''
    assert 'agentSkills.issueTracker must be a GitHub owner/repo' in result.stderr
