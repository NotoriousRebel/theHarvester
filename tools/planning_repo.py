"""Print the GitHub repository for a planning reference without contacting GitHub."""

import argparse
import re
import subprocess
import sys
from urllib.parse import urlsplit

DEFAULT_REPOSITORY = 'laramies/theHarvester'
TRACKER_SETTING = 'agentSkills.issueTracker'
REPOSITORY = re.compile(r'[A-Za-z0-9][A-Za-z0-9-]*/(?!\.{1,2}$)[A-Za-z0-9_.-]+')
ISSUE_PATH = re.compile(r'/([^/]+/[^/]+)/(?:issues|pull)/[1-9][0-9]*/?')
ISSUE_NUMBER = re.compile(r'#?[1-9][0-9]*')


def resolve_repository(reference: str | None) -> str:
    if reference is not None and not ISSUE_NUMBER.fullmatch(reference):
        if REPOSITORY.fullmatch(reference):
            return reference
        url = urlsplit(reference)
        if url.scheme == 'https' and url.netloc.lower() == 'github.com':
            match = ISSUE_PATH.fullmatch(url.path)
            if match and REPOSITORY.fullmatch(match[1]):
                return match[1]
        raise ValueError('expected an issue number, owner/repo, or a GitHub issue or pull request URL')

    result = subprocess.run(
        ('git', 'config', '--local', '--get', TRACKER_SETTING),
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode == 1 and not result.stderr:
        return DEFAULT_REPOSITORY
    if result.returncode:
        raise ValueError(result.stderr.strip() or f'Could not read {TRACKER_SETTING}')
    repository = result.stdout.strip()
    if not repository:
        return DEFAULT_REPOSITORY
    if not REPOSITORY.fullmatch(repository):
        raise ValueError(f'{TRACKER_SETTING} must be a GitHub owner/repo')
    return repository


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('reference', nargs='?', help='issue number, owner/repo, or GitHub issue or pull request URL')
    args = parser.parse_args()
    try:
        repository = resolve_repository(args.reference)
    except (OSError, ValueError) as error:
        parser.error(str(error))
    sys.stdout.write(f'{repository}\n')


if __name__ == '__main__':
    main()
