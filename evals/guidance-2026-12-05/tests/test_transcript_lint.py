import json
from pathlib import Path
import runpy
import subprocess
import sys


SCRIPT = Path(__file__).resolve().parents[1] / 'lint_transcript.py'
lint = runpy.run_path(str(SCRIPT))['lint']


def transcript(tool, arguments, *, success=True):
    records = (
        {'event': 'start', 'model': 'fixture-model', 'sources': [], 'environments': [], 'base': 'fixture'},
        {'event': 'prompt', 'sha256': 'redacted-in-fixture', 'content': 'sensitive fixture prompt'},
        {'event': 'tool', 'tool': tool, 'args': arguments, 'output': 'sensitive fixture output', 'success': success},
        {'event': 'message', 'text': 'fixture response'},
        {'event': 'end', 'status': 'completed', 'error': None},
    )
    return [json.dumps(record).encode() + b'\n' for record in records]


def test_valid_tool_failure_does_not_break_transcript_schema():
    lines = transcript('read_lines', {'path': 'missing.md', 'start': 1, 'end': 10}, success=False)
    assert lint(lines, 'K17') == []


def test_ignored_extra_tool_argument_fails_lint_without_payloads(tmp_path):
    trial = tmp_path / 'K17'
    trial.mkdir()
    logs = trial / 'transcript.jsonl'
    logs.write_bytes(
        b''.join(transcript('find_text', {'path_filter': '', 'text': 'sensitive query', 'path': 'host/secret-file'}))
    )
    result = subprocess.run([sys.executable, str(SCRIPT), str(logs)], capture_output=True, text=True)
    assert result.returncode == 1
    assert result.stderr == ''
    assert [json.loads(line) for line in result.stdout.splitlines()] == [
        {'trial': 'K17', 'sequence': 3, 'issue': 'extra_tool_argument', 'tool': 'find_text', 'count': 1},
        {'transcripts': 1, 'issues': 1},
    ]


def test_missing_and_wrong_type_are_distinct():
    lines = transcript('read_lines', {'path': 'missing.md', 'start': True})
    assert [issue['issue'] for issue in lint(lines, 'K17')] == [
        'missing_tool_argument',
        'invalid_type_tool_argument',
    ]


def test_unknown_tool_name_is_not_echoed_and_terminal_event_is_required():
    lines = transcript('host-private-tool', {'secret': 'secret'})
    assert lint(lines[:-1], 'K17') == [
        {'trial': 'K17', 'sequence': 3, 'issue': 'unexpected_tool'},
        {'trial': 'K17', 'sequence': 5, 'issue': 'missing_event', 'event': 'end'},
    ]


def test_rejects_duplicate_keys_even_if_decoded_object_would_validate():
    lines = transcript('paths', {'substring': ''})
    lines[2] = lines[2].replace(b'"substring": ""', b'"substring": "", "substring": ""')
    assert lint(lines, 'K17') == [{'trial': 'K17', 'sequence': 3, 'issue': 'invalid_json_record'}]
