#!/usr/bin/env python3
"""Check editor transcripts before admission without printing payloads.

Pass paths to completed trial transcript.jsonl files. Output is JSON Lines.
Exit status is 1 if any transcript fails.
"""

import argparse
import json
import re
import sys
from pathlib import Path

TOOL_ARGUMENTS = {
    'paths': {'substring': str},
    'read_lines': {'path': str, 'start': int, 'end': int},
    'find_text': {'path_filter': str, 'text': str},
    'replace_text': {'path': str, 'before': str, 'after': str},
}
EVENT_FIELDS = {
    'start': {'model': str, 'sources': list, 'environments': list, 'base': str},
    'prompt': {'sha256': str, 'content': str},
    'tool': {'tool': str, 'args': dict, 'output': str, 'success': bool},
    'message': {'text': str},
    'end': {'status': str, 'error': type(None)},
}


def unique_object(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError('duplicate JSON field')
        obj[key] = value
    return obj


def field_issues(obj, schema):
    missing = schema.keys() - obj.keys()
    extra = obj.keys() - schema.keys()
    incorrect = [key for key, kind in schema.items() if key in obj and type(obj[key]) is not kind]
    return [
        (code, len(fields)) for code, fields in (('missing', missing), ('extra', extra), ('invalid_type', incorrect)) if fields
    ]


def lint(lines, trial):
    issues = []
    counts = {'start': 0, 'prompt': 0, 'end': 0}
    last_seq = 0
    ended = False

    def issue(sequence, problem, **details):
        issues.append({'trial': trial, 'sequence': sequence, 'issue': problem, **details})

    for sequence, line in enumerate(lines, 1):
        last_seq = sequence
        try:
            record = json.loads(line, object_pairs_hook=unique_object)
        except ValueError, UnicodeError:
            issue(sequence, 'invalid_json_record')
            continue
        event = record.get('event') if isinstance(record, dict) else None
        if not isinstance(event, str) or event not in EVENT_FIELDS:
            issue(sequence, 'unexpected_event')
            continue

        if ended or (sequence == 1 and event != 'start') or (sequence == 2 and event != 'prompt'):
            issue(sequence, 'unexpected_event_position')
        if event in counts:
            counts[event] += 1
            if counts[event] > 1:
                issue(sequence, 'duplicate_event', event=event)

        problems = field_issues(record, {'event': str, **EVENT_FIELDS[event]})
        for problem, count in problems:
            issue(sequence, f'{problem}_event_field', event=event, count=count)
        if problems:
            continue

        if event == 'tool':
            tool = record['tool']
            if tool not in TOOL_ARGUMENTS:
                issue(sequence, 'unexpected_tool')
                continue
            for problem, count in field_issues(record['args'], TOOL_ARGUMENTS[tool]):
                issue(sequence, f'{problem}_tool_argument', tool=tool, count=count)
        elif event == 'end':
            ended = True
            if record['status'] != 'completed':
                issue(sequence, 'unsuccessful_trial_end')

    for event, count in counts.items():
        if not count:
            issue(last_seq + 1, 'missing_event', event=event)
    return issues


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('transcripts', type=Path, nargs='+')
    args = parser.parse_args(argv)
    total_issues = 0
    for index, path in enumerate(args.transcripts, 1):
        trial = path.parent.name
        if not re.fullmatch(r'[A-Z][0-9]{2}', trial):
            trial = f'input-{index}'
        try:
            with path.open('rb') as raw:
                issues = lint(raw, trial)
        except OSError:
            issues = [{'trial': trial, 'sequence': None, 'issue': 'transcript_unreadable'}]
        total_issues += len(issues)
        for issue in issues:
            sys.stdout.write(json.dumps(issue, sort_keys=True) + '\n')
    sys.stdout.write(json.dumps({'transcripts': len(args.transcripts), 'issues': total_issues}) + '\n')
    return int(total_issues > 0)


if __name__ == '__main__':
    raise SystemExit(main())
