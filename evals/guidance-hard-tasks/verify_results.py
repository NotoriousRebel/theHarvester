"""Verify the published evidence and recompute both registered decisions offline."""

import gzip
import hashlib
import json
import sys
import tarfile
from collections import Counter
from pathlib import Path
from statistics import median

HERE = Path(__file__).resolve().parent


def read_json(name):
    return json.loads((HERE / name).read_bytes())


def digest(data):
    return hashlib.sha256(data).hexdigest()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def verify_inputs():
    frozen = read_json('frozen-hashes.json')
    path = HERE / 'frozen-inputs.tar.gz'
    require(digest(path.read_bytes()) == frozen['archive_sha256'], path.name)
    with tarfile.open(path) as archive:
        for name, expected in frozen['inputs'].items():
            member = archive.extractfile(name)
            require(member is not None and digest(member.read()) == expected, name)
    for name in ('protocol.json', 'assignments.json'):
        require(digest((HERE / name).read_bytes()) == frozen['inputs'][f'evidence/{name}'], name)
    for name, expected in read_json('exposure/manifest.json').items():
        require(digest((HERE / 'exposure' / name).read_bytes()) == expected, name)


def verify_results():
    assignments = read_json('assignments.json')
    probes = read_json('artifact-probes.json')
    provenance = read_json('judge-audit.json')
    scores = read_json('scores.json')
    coverage = read_json('exposure/replay-coverage.json')
    exposures = read_json('exposure/summary.json')
    require(not exposures['failed_checks'], 'Worker exposure checks')
    require(set(assignments) == set(coverage['by_trial']) and len(assignments) == 18, 'Worker count')
    require(all(row['full_replay'] for row in coverage['by_trial'].values()), 'Incomplete replay')
    for task, result in scores.items():
        labels = {key for key, row in assignments.items() if row['task'] == task}
        submitted = result['submissions']
        require(labels == set(submitted), f'{task} trial set')
        counts = Counter(row['condition'] for row in submitted.values())
        require(counts == dict.fromkeys('ABC', 3), f'{task} treatment sizes')
        packet = gzip.decompress((HERE / f'{task}-blind.txt.gz').read_bytes())
        audit = provenance[task]
        require(digest(packet) == result['packet_sha256'] == audit['prompt_sha256'], f'{task} judge input')
        require(audit['completed'] and not audit['tool_calls'], f'{task} judge isolation')
        judgments = {key.removeprefix('Sample '): val for key, val in read_json(f'{task}-judge.json').items()}
        require(len(judgments) == len({row['blind_id'] for row in submitted.values()}) == 9, f'{task} judge sample count')
        for key, row in submitted.items():
            grade = probes[key]
            require(row['condition'] == assignments[key]['condition'] and row['block'] == assignments[key]['block'], key)
            require(grade['build_exit'] == grade['install_exit'] == 0 and grade['integrity_verified'], key)
            votes = grade['probes']
            require(len(votes) == 8, key)
            passed = sum(v['verdict'] == 'passed' for v in votes.values())
            judgment = judgments[row['blind_id'].removeprefix('Sample ')]
            points = [v for v in judgment.values() if type(v) is int]
            require(len(points) == 2 and set(points) <= {0, 1} and judgment == row['judge'], key)
            require(passed == grade['probe_points'] == row['probes'] and sum(points) == row['judge_points'], key)
            require(row['total'] == passed + sum(points), key)
        medians = {arm: median(r['total'] for r in submitted.values() if r['condition'] == arm) for arm in 'ABC'}
        selected = 'C'
        for arm in 'BA':
            if medians[arm] >= medians[selected] + 2:
                selected = arm
        require(medians == result['medians'] and selected == result['selected'], task)
        sys.stdout.write(f'{task}: medians {medians}, selected {selected}\n')
    require(set(scores) == {'provider', 'release'}, 'Task set')
    for task, controls in read_json('controls.json').items():
        for name, control in controls['controls'].items():
            grade = probes[f'{task}-{name}']
            expected = 8 if name == 'positive' else 0
            require(grade['probe_points'] == control['score'] == expected and control['integrity_verified'], name)
    sys.stdout.write(f'{len(assignments)} trials, {coverage["published_calls"]} recorded calls\n')


if __name__ == '__main__':
    verify_inputs()
    verify_results()
