"""Verify the published exposure audit against clean condition trees, offline."""

import gzip
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path, PurePosixPath
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
TOOL_FIELDS = {
    'paths': {'substring': str},
    'find_text': {'path_filter': str, 'text': str},
    'read_lines': {'path': str, 'start': int, 'end': int},
    'replace_text': {'path': str, 'before': str, 'after': str},
}
SEARCH_SUFFIXES = {'.md', '.py', '.txt', '.toml', '.yml', '.yaml', '.mdc', '.rst', '.html', '.js', '.css'}
GIT_ENV = {
    **os.environ,
    'GIT_CONFIG_GLOBAL': os.devnull,
    'GIT_CONFIG_NOSYSTEM': '1',
    'GIT_NO_REPLACE_OBJECTS': '1',
    'GIT_OPTIONAL_LOCKS': '0',
}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def file_text(data):
    return data.decode('utf-8', errors='replace').replace('\r\n', '\n').replace('\r', '\n')


class VerificationError(ValueError):
    pass


def require(condition, problem):
    if not condition:
        raise VerificationError(problem)


def argument_rows():
    with gzip.open(HERE / 'tool-arguments.jsonl.gz', 'rb') as stream:
        data = stream.read(512 * 1024 + 1)
    require(0 < len(data) <= 512 * 1024 and data.endswith(b'\n'), 'invalid argument stream size or termination')
    rows = []
    for line in data.splitlines():
        row = json.loads(line)
        require(isinstance(row, dict) and set(row) == {'trial', 'seq', 'tool', 'args'}, 'invalid argument record')
        require(type(row['seq']) is int and row['seq'] > 0, 'invalid sequence number')
        require(isinstance(row['trial'], str) and isinstance(row['tool'], str), 'invalid argument identity')
        require(isinstance(row['args'], dict), 'invalid argument object')
        rows.append(row)
    return rows


def load_condition(trial, work_dir):
    folder = work_dir / trial
    args = [sys.executable, '-I', str(HERE / 'materialize.py'), trial, str(folder)]
    result = subprocess.run(args, env=GIT_ENV, capture_output=True, timeout=45)
    require(result.returncode == 0, 'could not reconstruct the registered clean tree')
    tracked = subprocess.run(
        ['git', 'ls-files', '-z'],
        cwd=folder,
        env=GIT_ENV,
        capture_output=True,
        timeout=10,
    )
    require(tracked.returncode == 0, 'could not enumerate clean files')
    files = {}
    for name in tracked.stdout.decode().rstrip('\0').split('\0'):
        path = PurePosixPath(name)
        require(not path.is_absolute() and '..' not in path.parts and '.git' not in path.parts, 'unsafe snapshot path')
        artifact = folder / path
        require(artifact.resolve() == artifact and artifact.is_file(), 'non-regular snapshot path')
        files[name] = artifact.read_bytes()
    return files


class Broker:
    """Reproduce returned strings in memory. No tool argument is an OS path."""

    def __init__(self, snapshot):
        self.files = dict(snapshot)
        self.directories = {str(parent) for name in snapshot for parent in PurePosixPath(name).parents}

    def paths(self, substring):
        return '\n'.join(path for path in sorted(self.files) if substring.casefold() in path.casefold())

    def find_text(self, path_filter, text):
        returned = []
        for path, data in sorted(self.files.items()):
            if path_filter.casefold() not in path.casefold() or PurePosixPath(path).suffix.lower() not in SEARCH_SUFFIXES:
                continue
            for number, line in enumerate(file_text(data).splitlines(), 1):
                if text.casefold() in line.casefold():
                    returned.append(f'{path}:{number}: {line[:350]}')
                    if len(returned) == 55:
                        return '\n'.join(returned)
        return '\n'.join(returned)

    def read_lines(self, path, start, end):
        if path not in self.files:
            raise ValueError('File unavailable')
        start = max(1, start)
        end = min(start + 179, end)
        lines = file_text(self.files[path]).splitlines()
        return '\n'.join(f'{i}: {lines[i - 1][:1200]}' for i in range(start, min(end, len(lines)) + 1))

    def replace_text(self, path, before, after):
        if (
            not path.endswith('.py')
            or not path.startswith(('tests/', 'theHarvester/'))
            or any(part in ('', '..', '.') for part in path.split('/'))
        ):
            raise ValueError('Choose a Python path beneath the package or tests')
        if str(PurePosixPath(path).parent) not in self.directories:
            raise ValueError('Path is unavailable')
        old = self.files.get(path, b'').decode().replace('\r\n', '\n').replace('\r', '\n')
        if (not before and path in self.files) or (before and old.count(before) != 1):
            raise ValueError('Snippet must match exactly once')
        self.files[path] = (old.replace(before, after, 1) if before else after).encode()
        return 'Applied.'

    def replay(self, tool, args):
        schema = TOOL_FIELDS.get(tool)
        if schema is None:
            raise VerificationError('unknown tool')
        require(all(key in args and type(args[key]) is kind for key, kind in schema.items()), 'invalid required arguments')
        extra = args.keys() - schema.keys()
        if extra:
            require(tool == 'find_text' and extra == {'path'} and isinstance(args['path'], str), 'unexpected historical extras')
        try:
            output = getattr(self, tool)(**{key: args[key] for key in schema})
            return True, output, len(extra)
        except (ValueError, UnicodeError) as error:
            return False, str(error), len(extra)


def run():
    trials = json.loads((HERE / 'conditions.json').read_text())
    require(all(re.fullmatch(r'[A-Z][0-9]{2}', trial) for trial in trials), 'invalid trial identifiers')
    manifest = json.loads((HERE / 'exposure' / 'manifest.json').read_text())
    evidence = (HERE / 'exposure' / 'broker-calls.jsonl').read_bytes()
    require(sha(evidence) == manifest['broker-calls.jsonl'], 'published call evidence hash mismatch')
    expected = [json.loads(line) for line in evidence.splitlines()]
    rows = argument_rows()
    require(len(rows) == len(expected) == 449, 'call count mismatch')
    failed = ignored = 0
    seen = set()
    with TemporaryDirectory(prefix='guidance-replay-') as directory:
        broker = None
        active_trial = None
        last_seq = 0
        for argument, record in zip(rows, expected, strict=True):
            trial, sequence, tool, args = (argument[key] for key in ('trial', 'seq', 'tool', 'args'))
            require(trial in trials, 'unknown trial')
            prefix = f'{trial} sequence {sequence}'
            require(all(argument[key] == record[key] for key in ('trial', 'seq', 'tool')), prefix + ': call identity mismatch')
            if trial != active_trial:
                require(trial not in seen, prefix + ': noncontiguous trial')
                seen.add(trial)
                broker = Broker(load_condition(trial, Path(directory).resolve()))
                active_trial = trial
                last_seq = 0
            require(sequence > last_seq, prefix + ': invalid ordering')
            last_seq = sequence
            canonical_args = json.dumps(args, sort_keys=True, ensure_ascii=False, separators=(',', ':')).encode()
            require(sha(canonical_args) == record['args_sha256'], prefix + ': arguments hash mismatch')
            assert broker is not None
            success, output, extras = broker.replay(tool, args)
            output_bytes = output.encode()
            require(
                sha(output_bytes) == record['output_sha256'] and len(output_bytes) == record['output_bytes'],
                prefix + ': returned result hash or length mismatch',
            )
            require(success == record['success'], prefix + ': status mismatch')
            require(extras == record['ignored_extra_argument_count'], prefix + ': extra argument count mismatch')
            failed += not success
            ignored += bool(extras)
    require(seen == set(trials) and failed == 3 and ignored == 3, 'trial, error, or ignored-argument total mismatch')
    sys.stdout.write(
        f'Verified {len(rows)} arguments and results across {len(seen)} trials, including {failed} errors and {ignored} ignored-argument calls.\n'
    )


if __name__ == '__main__':
    try:
        run()
    except VerificationError as error:
        sys.stderr.write(f'Replay verification failed: {error}\n')
        raise SystemExit(1) from None
    except ValueError, KeyError, OSError, subprocess.TimeoutExpired:
        # Never print input paths, query text, edit payloads, or tool results.
        sys.stderr.write('Replay verification failed while reading or reconstructing inputs.\n')
        raise SystemExit(1) from None
