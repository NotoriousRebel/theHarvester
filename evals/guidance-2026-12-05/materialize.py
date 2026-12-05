"""Recreate one clean ablation input from the synchronized fork, offline."""

import argparse
import ast
import hashlib
import io
import json
import subprocess
import sys
import tarfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
BASE = '6dd48654695bfb0d8a5c5a39bdaf0edab49612d2'


def git(directory: Path, *args: str) -> bytes:
    return subprocess.check_output(['git', *args], cwd=directory)


def without_functions(source: str, names: set[str]) -> str:
    lines = source.splitlines(keepends=True)
    for node in reversed(ast.parse(source).body):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name in names:
            del lines[node.lineno - 1 : node.end_lineno]
    return ''.join(lines)


def mask_report_command(directory: Path) -> None:
    implementation = directory / 'theHarvester/saved_run_report.py'
    source = implementation.read_text()
    start = source.index("    reports.add_parser(\n        'targets',")
    end = source.index('    return parser', start)
    source = source[:start] + source[end:]
    start = source.index("    if args.report == 'targets':")
    end = source.index("    if args.report == 'hostname-changes':", start)
    implementation.write_text(without_functions(source[:start] + source[end:], {'_list_targets'}))

    tests = directory / 'tests/test_saved_run_report_cli.py'
    source = tests.read_text()
    names = {
        node.name
        for node in ast.parse(source).body
        if isinstance(node, ast.FunctionDef) and node.name.startswith('test_list_targets_')
    }
    assert len(names) == 4
    tests.write_text(
        without_functions(source, names).replace('{contributions,hostname-changes,targets}', '{contributions,hostname-changes}')
    )


def apply_condition(directory: Path, condition: str, protocol: dict) -> str:
    code_digest = hashlib.sha256()
    for file in sorted(directory.rglob('*')):
        if not file.is_file():
            continue
        relative = file.relative_to(directory)
        path = relative.as_posix()
        guidance = (
            relative.suffix.lower() in {'.md', '.mdc', '.rst', '.adoc', '.rules'}
            or path.startswith(
                ('docs/', '.github/ISSUE_TEMPLATE/', '.cursor/', '.agents/skills/', '.claude/skills/', '.codex/skills/')
            )
            or relative.name == '.cursorrules'
        )
        if guidance:
            domain = path in {'GLOSSARY.md', 'docs/architecture.md'} or path.startswith('docs/adr/')
            if condition != 'A' and path != 'AGENTS.md' and (condition == 'C' or not domain):
                file.unlink()
        else:
            code_digest.update(path.encode() + bytes(1) + file.read_bytes())
    if condition != 'A':
        (directory / 'AGENTS.md').write_text(protocol['minimal_root'] + (protocol['domain_pointer'] if condition == 'B' else ''))
    return code_digest.hexdigest()


def main() -> None:
    trials = json.loads((HERE / 'conditions.json').read_text())
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('trial', choices=sorted(trials))
    parser.add_argument('destination', type=Path, help='A new directory for the reconstructed input')
    args = parser.parse_args()
    trial = trials[args.trial]
    directory = args.destination.resolve()
    directory.mkdir(parents=True, exist_ok=False)
    with tarfile.open(fileobj=io.BytesIO(git(HERE.parents[1], 'archive', BASE))) as archive:
        archive.extractall(directory, filter='data')
    mask_report_command(directory)
    protocol = json.loads((HERE / 'preregistration.json').read_text())
    assert apply_condition(directory, trial['condition'], protocol) == trial['common_code_sha256']
    git(directory, 'init', '--quiet', '-b', 'trial')
    git(directory, 'add', '-f', '.')
    assert git(directory, 'write-tree').decode().strip() == trial['tree']
    commits = json.loads((HERE / 'clean-commits.json').read_text())
    digest = subprocess.check_output(
        ['git', 'hash-object', '-t', 'commit', '-w', '--stdin'], cwd=directory, input=commits[args.trial].encode()
    )
    assert digest.decode().strip() == trial['commit']
    git(directory, 'update-ref', 'HEAD', trial['commit'])
    assert not git(directory, 'status', '--porcelain')
    sys.stdout.write(trial['commit'] + '\n')


if __name__ == '__main__':
    main()
