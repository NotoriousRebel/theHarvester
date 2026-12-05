"""Offline behavioral probes for the public saved-run report CLI."""

from __future__ import annotations

import asyncio
import json
import os
import sqlite3
from contextlib import closing
from pathlib import Path
from typing import TYPE_CHECKING, NamedTuple
from uuid import UUID

import pytest

from tests.test_saved_run_report_cli import _completed_run
from theHarvester import saved_run_report
from theHarvester.lib import database as database_module
from theHarvester.lib.completed_result import ResultObservation
from theHarvester.lib.database import ResultStore, RunLifecycleStore

if TYPE_CHECKING:
    from collections.abc import Callable


class ReportResult(NamedTuple):
    code: int
    stdout: str
    stderr: str


def _run_id(index: int) -> UUID:
    return UUID(f'{index:08d}-0000-4000-8000-000000000000')


async def _create_database(
    database: Path,
    targets: tuple[str, ...] = (),
    *,
    with_observation: bool = False,
    with_nonfinalized_records: bool = False,
) -> None:
    store = ResultStore(database)
    try:
        await store.initialize()
        for index, target in enumerate(targets, start=1):
            observations = (
                (ResultObservation('fixture', 'hostname', 'old.probe.test'),) if with_observation else ()
            )
            await store.save_run(_completed_run(_run_id(index), target=target, observations=observations))
        if with_nonfinalized_records:
            lifecycle = RunLifecycleStore(database)
            instant = '2026-08-23T12:01:00+00:00'
            for index, (target, status) in enumerate(
                (('queued.probe.test', 'queued'), ('COUNTED.PROBE.TEST.', 'running')), start=len(targets) + 1
            ):
                await lifecycle.create(
                    run_id=str(_run_id(index)),
                    target=target,
                    status=status,
                    origin='api',
                    created_at=instant,
                    started_at=instant if status == 'running' else None,
                    request_json='{}',
                )
            await store.record_observations(
                'legacy.probe.test', ('old.legacy.probe.test',), 'hostname', 'fixture'
            )
    finally:
        await store.dispose()


@pytest.fixture
def report(
    capsys: pytest.CaptureFixture[str], request: pytest.FixtureRequest, tmp_path: Path
) -> Callable[..., ReportResult]:
    def invoke(*args: str) -> ReportResult:
        try:
            code = saved_run_report.main(list(args))
        except SystemExit as error:
            code = error.code
        output = capsys.readouterr()
        receipt_file = os.environ.get('TH_REPORT_PROBE_RECEIPTS')
        if receipt_file:
            def scrub(value: str) -> str:
                return value.replace(str(tmp_path), '<fixture-dir>')

            receipt = {
                'probe': request.node.name,
                'argv': ['harvest-report', *(scrub(arg) for arg in args)],
                'exit_code': code,
                'stdout': scrub(output.out),
                'stderr': scrub(output.err),
            }
            with Path(receipt_file).open('a', encoding='utf-8') as receipts:
                receipts.write(json.dumps(receipt, ensure_ascii=False, sort_keys=True) + '\n')
        return ReportResult(code, output.out, output.err)

    return invoke


def _inventory(report: Callable[..., ReportResult], database: Path) -> object:
    result = report('targets', '--database', str(database), '--format', 'json')
    assert result.code == 0
    assert result.stderr == ''
    return json.loads(result.stdout)


def test_default_database_and_sorted_table(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, report: Callable[..., ReportResult]
) -> None:
    database = tmp_path / 'default.sqlite'
    asyncio.run(_create_database(database, ('zulu.probe.test', 'ALPHA.PROBE.TEST.', 'alpha.probe.test')))
    monkeypatch.setattr(database_module, '_DEFAULT_DATABASE', database)

    result = report('targets')

    assert result.code == 0
    assert result.stderr == ''
    heading, *rows = result.stdout.splitlines()
    assert heading.split() == ['TARGET', 'RUNS']
    assert [row.rsplit(maxsplit=1) for row in rows] == [['alpha.probe.test', '2'], ['zulu.probe.test', '1']]


def test_json_canonical_duplicate_counts(tmp_path: Path, report: Callable[..., ReportResult]) -> None:
    database = tmp_path / 'runs.sqlite'
    asyncio.run(
        _create_database(database, ('Zulu.probe.test.', 'PROBE.TEST.', 'probe.test', ' ProBe.Test. ', 'a.probe.test'))
    )

    assert _inventory(report, database) == {
        'targets': [
            {'target': 'a.probe.test', 'run_count': 1},
            {'target': 'probe.test', 'run_count': 3},
            {'target': 'zulu.probe.test', 'run_count': 1},
        ]
    }


def test_exact_www_label_and_case_sensitive_free_text(tmp_path: Path, report: Callable[..., ReportResult]) -> None:
    database = tmp_path / 'runs.sqlite'
    asyncio.run(
        _create_database(database, ('  North Lab  ', 'north lab', 'North Lab', 'WWW.PROBE.TEST.', 'probe.test'))
    )

    assert _inventory(report, database) == {
        'targets': [
            {'target': 'North Lab', 'run_count': 2},
            {'target': 'north lab', 'run_count': 1},
            {'target': 'probe.test', 'run_count': 1},
            {'target': 'www.probe.test', 'run_count': 1},
        ]
    }


def test_idna_and_canonical_network_identifiers(tmp_path: Path, report: Callable[..., ReportResult]) -> None:
    database = tmp_path / 'runs.sqlite'
    asyncio.run(
        _create_database(
            database,
            (
                'café.example',
                'XN--CAF-DMA.EXAMPLE.',
                '2001:0DB8:0001:0:0:0:0:00B0',
                '2001:db8:1::b0',
                '203.0.113.39/24',
                '203.0.113.0/24',
                'as064497',
                'AS64497',
            ),
        )
    )

    assert _inventory(report, database) == {
        'targets': [
            {'target': '2001:db8:1::b0', 'run_count': 2},
            {'target': '203.0.113.0/24', 'run_count': 2},
            {'target': 'AS64497', 'run_count': 2},
            {'target': 'xn--caf-dma.example', 'run_count': 2},
        ]
    }


def test_empty_inventory_and_unknown_target_diagnostic(tmp_path: Path, report: Callable[..., ReportResult]) -> None:
    database = tmp_path / 'empty.sqlite'
    asyncio.run(_create_database(database))

    assert _inventory(report, database) == {'targets': []}
    table = report('targets', '--database', str(database))
    assert table.code == 0
    assert table.stderr == ''
    assert table.stdout.split() == ['TARGET', 'RUNS']

    missing_target = report('contributions', '--database', str(database), '--target', 'unknown.probe.test')
    assert missing_target.code == 2
    assert missing_target.stdout == ''
    assert 'unknown.probe.test' in missing_target.stderr
    assert 'harvest-report targets' in missing_target.stderr


def test_target_inventory_rejects_scope_selectors(tmp_path: Path, report: Callable[..., ReportResult]) -> None:
    database = tmp_path / 'runs.sqlite'
    asyncio.run(_create_database(database, ('scope.probe.test',)))

    results = [
        (selector, report('targets', '--database', str(database), selector, *values))
        for selector, values in (
            ('--run-id', (str(_run_id(1)),)),
            ('--target', ('scope.probe.test',)),
            ('--all-targets', ()),
        )
    ]
    for selector, result in results:
        assert result.code == 2, selector
        assert result.stdout == '', selector
        assert selector in result.stderr


def test_saved_rows_and_legacy_schema_marker_remain_unchanged(
    tmp_path: Path, report: Callable[..., ReportResult]
) -> None:
    database = tmp_path / 'legacy-marker.sqlite'
    asyncio.run(_create_database(database, (' OLD.PROBE.TEST. ', 'old.probe.test'), with_observation=True))
    with closing(sqlite3.connect(database)) as connection:
        connection.execute('PRAGMA user_version = 7')
        before = tuple(connection.iterdump())

    assert _inventory(report, database) == {'targets': [{'target': 'old.probe.test', 'run_count': 2}]}

    with closing(sqlite3.connect(database)) as connection:
        assert connection.execute('PRAGMA user_version').fetchone() == (7,)
        assert tuple(connection.iterdump()) == before


def test_count_finalized_evidence_only_across_pagination_boundary(
    tmp_path: Path, report: Callable[..., ReportResult]
) -> None:
    database = tmp_path / 'runs.sqlite'
    targets = ('oldest.probe.test', *('counted.probe.test',) * 53)
    asyncio.run(_create_database(database, targets, with_nonfinalized_records=True))

    assert _inventory(report, database) == {
        'targets': [
            {'target': 'counted.probe.test', 'run_count': 53},
            {'target': 'oldest.probe.test', 'run_count': 1},
        ]
    }
