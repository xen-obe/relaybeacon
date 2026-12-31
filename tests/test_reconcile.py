import csv
import hashlib
import json
import os
import sqlite3
import tempfile
import unittest
from contextlib import closing, contextmanager
from datetime import datetime
from pathlib import Path
from unittest.mock import MagicMock, patch

from relay_manager.events import Events
from relay_manager.ledger import PENDING, REQUESTS, USAGE, Ledger, connection, summary, tokens
from relay_manager.reconcile import reconcile


def label_hash(value):
    return hashlib.sha256(value.encode()).hexdigest()


class ReconcileTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.path = self.root / 'ledger.sqlite3'
        self.ledger = Ledger(self.path)
        self.bill = self.root / 'bill.json'
        self.day = '2026-12-02'

    def record(self, counts, *, model='m', site='alpha', stamp='2026-12-02T12:00:00+00:00'):
        with patch('relay_manager.ledger.datetime', wraps=datetime) as clock:
            clock.now.return_value = datetime.fromisoformat(stamp)
            request = self.ledger.begin_request('sample', None, 'a' * 64, site, model)
            self.ledger.record(site, model, 200, 'ok', counts, request_id=request['request_id'])
        return request['request_id']

    def bill_row(self, total, model='m', **fields):
        return {'date': self.day, 'model': model, 'total_tokens': total} | fields

    def write_json(self, rows):
        self.bill.write_text(json.dumps(rows), encoding='utf-8')

    def run_experiment(self, **options):
        return reconcile(self.path, self.bill, **({'site': 'alpha', 'start_date': self.day,
                                                 'end_date': self.day, 'prefiltered': True} | options))

    def assert_not_comparable(self, result):
        self.assertEqual(result['verdict'], 'INCONCLUSIVE')
        self.assertEqual(result['observed_result']['comparisons'], [])
        self.assertIsNone(result['observed_result']['unexplained_tokens'])

    def assert_unexecuted_local_snapshot(self, result):
        from relay_beacon.experiment import ExperimentRecord
        from relay_manager.risk import experiment_for_archive

        self.assertEqual(result['verdict'], 'NOT_RUN')
        self.assertIsNone(result['request_hash'])
        self.assertIsNone(result['response_hash'])
        with closing(sqlite3.connect(self.path)) as db:
            (request_id, stamp), = db.execute('SELECT request_id,stamp FROM requests').fetchall()
        local = [dict(row=1, date=self.day, model='m', request_id=request_id, stamp=stamp,
                      status=200, result='ok', input_tokens=2, output_tokens=3, total_tokens=5)]
        snapshot = [result['conditions'], local, [], []]
        self.assertEqual(result['observed_result']['local_snapshot_hash'], hashlib.sha256(
            json.dumps(snapshot, sort_keys=True, separators=(',', ':')).encode(),
        ).hexdigest())
        self.assertEqual(result['observed_result']['local_usage']['by_request'],
                         [dict(local[0], model=label_hash('m'), request_id=label_hash(request_id))])
        self.assertEqual(result['observed_result']['pending'], [])
        self.assertEqual(result['observed_result']['inconsistent_ledger_requests'], [])
        self.assertEqual(ExperimentRecord(**result).to_record_dict(), result)
        self.assertEqual(experiment_for_archive(result), result | {'verdict_at_time': 'NOT_RUN'})

    def test_site_requires_explicit_scope(self):
        self.record((2, 3, 5))
        self.write_json(self.bill_row(8))
        result = reconcile(self.path, self.bill, site='alpha', start_date=self.day, end_date=self.day)
        self.assert_not_comparable(result)
        self.assertEqual(result['conditions']['site_source'], 'unspecified')
        scoped = self.run_experiment()
        self.assertEqual(scoped['conditions']['site_source'], 'caller_prefiltered')
        self.assertEqual(scoped['verdict'], 'FALSIFIED')
        self.assertNotEqual(scoped['request_hash'], result['request_hash'])

    def test_file_and_row_sites_must_agree(self):
        self.record((2, 3, 5))
        for bill in ({'site': 'beta', 'rows': [self.bill_row(8)]},
                     {'site': 'beta', 'rows': [self.bill_row(8, site='alpha')]},
                     {'site': 'alpha', 'rows': [self.bill_row(8, site='beta')]},
                     {'site': None, 'data': [self.bill_row(8)]},
                     [self.bill_row(2, site='beta'), self.bill_row(8)],
                     [self.bill_row(8, site='alpha'), self.bill_row(1, site='')]):
            with self.subTest(bill=bill):
                self.write_json(bill)
                self.assert_not_comparable(self.run_experiment())
        self.write_json({'site': 'alpha', 'usage': [self.bill_row(5)]})
        result = self.run_experiment(prefiltered=False)
        self.assertEqual(result['conditions']['site_source'], 'file')
        self.assertEqual(result['verdict'], 'NOT_FALSIFIED')

    def test_csv_declared_site_cannot_be_empty_or_omitted(self):
        self.record((2, 3, 5))
        self.bill = self.root / 'bill.csv'
        for tail in (',', '', ',   '):
            with self.subTest(tail=tail):
                self.bill.write_text('date,model,total_tokens,site\n2026-12-02,m,2,beta\n'
                                     f'2026-12-02,m,8{tail}\n', encoding='utf-8')
                result = self.run_experiment()
                self.assert_not_comparable(result)
                self.assertEqual(result['conditions']['site_source'], 'row')

    def test_site_whitespace_cannot_skip_a_row_or_change_scope(self):
        self.record((2, 3, 5))
        for site in ('alpha ', '\u3000alpha', 'alpha\u00a0'):
            with self.subTest(site=site):
                self.write_json([self.bill_row(8, site='alpha'), self.bill_row(1, site=site)])
                result = self.run_experiment()
                self.assert_not_comparable(result)
                self.assertEqual(result['observed_result']['reason'], 'invalid_row_site')
                self.assertEqual(result['observed_result']['unmatched'][0]['rows'], [{'row': 2}])
                invalid = self.run_experiment(site=site)
                self.assertEqual(invalid['verdict'], 'NOT_RUN')
                self.assertEqual(invalid['observed_result']['reason'], 'invalid_conditions')
                self.assertIsNone(invalid['conditions']['site_sha256'])

    def test_unscoped_local_rows_cannot_disappear_from_the_snapshot(self):
        self.record((2, 3, 5))
        self.record((1, 1, 2), model='PRIVATE_MODEL')
        self.write_json(self.bill_row(8))
        for table in ('usage', 'requests'):
            for site in (b'alpha', '', 'alpha\u3000', 'a\x00lpha'):
                with self.subTest(table=table, site=site):
                    with closing(sqlite3.connect(self.path)) as db, db:
                        for source in ('usage', 'requests'):
                            db.execute(f'UPDATE {source} SET site=? WHERE total_tokens=2',
                                       (site if source == table else 'beta',))
                    result = self.run_experiment()
                    self.assert_not_comparable(result)
                    self.assertEqual(result['observed_result']['reason'], 'invalid_ledger_site')
                    self.assertIsNone(result['request_hash'])
                    self.assertIsNone(result['response_hash'])
                    self.assertIsNone(result['observed_result']['local_usage'])
                    self.assertNotIn(label_hash('PRIVATE_MODEL'), json.dumps(result))

    def test_bad_local_site_outside_period_does_not_block_settled_rows(self):
        self.record((2, 3, 5))
        self.record((1, 1, 2), stamp='2026-12-01T23:59:59Z')
        with closing(sqlite3.connect(self.path)) as db, db:
            for table in ('usage', 'requests'):
                db.execute(f'UPDATE {table} SET site=? WHERE total_tokens=2', (b'alpha',))
        self.write_json(self.bill_row(5))
        self.assertEqual(self.run_experiment()['verdict'], 'NOT_FALSIFIED')

    def test_empty_csv_retains_declared_columns_not_an_inferred_summary(self):
        self.record((2, 3, 5))
        self.bill = self.root / 'empty.csv'
        for tail in ('', 'beta,m,2026-12-02,request,other,5\n'):
            with self.subTest(tail=tail):
                self.bill.write_text('site,model,date,row_type,relay_request_id,total_tokens\n' + tail,
                                     encoding='utf-8')
                result = self.run_experiment(prefiltered=False)
                self.assert_not_comparable(result)
                self.assertEqual(result['observed_result']['reason'], 'no_bill_rows_in_scope')
                self.assertEqual(result['conditions']['request_mapping'], 'relay_request_id')
                self.assertEqual(result['conditions']['bill_granularity'], 'request')
                self.assertIs(result['conditions']['row_type_declared'], True)
        self.bill.write_text('site,model,date,row_type,total_tokens\n', encoding='utf-8')
        result = self.run_experiment(prefiltered=False)
        self.assert_not_comparable(result)
        self.assertIs(result['conditions']['row_type_declared'], True)
        self.assertIsNone(result['conditions']['bill_granularity'])
        self.assertIsNone(result['conditions']['request_mapping'])

    def test_empty_json_scope_keeps_only_explicit_layout_evidence(self):
        for wrapper, expected in (({}, None), ({'row_type': 'summary'}, 'summary'),
                                  ({'row_type': 'request'}, 'request')):
            with self.subTest(wrapper=wrapper):
                self.write_json({'site': 'alpha', 'rows': [], **wrapper})
                result = self.run_experiment(prefiltered=False)
                self.assert_not_comparable(result)
                self.assertEqual(result['conditions']['bill_granularity'], expected)
                self.assertEqual(result['conditions']['row_type_declared'], bool(wrapper))

    def test_partial_exports_cannot_supply_a_verdict(self):
        self.record((2, 3, 5))
        for flag in ({'has_more': True}, {'has_more': 'false'}, {'truncated': True},
                     {'partial': True}, {'next_page': 2}, {'next_cursor': 'PRIVATE_CURSOR'},
                     {'next_page_token': 'PRIVATE_TOKEN'}):
            for total in (5, 8):
                with self.subTest(flag=flag, total=total):
                    self.write_json({'site': 'alpha', 'data': [self.bill_row(total)], **flag})
                    result = self.run_experiment(prefiltered=False)
                    self.assert_not_comparable(result)
                    self.assertEqual(result['observed_result']['reason'], 'incomplete_bill_export')
                    self.assertEqual(result['response_hash'], hashlib.sha256(self.bill.read_bytes()).hexdigest())
                    self.assertNotIn('PRIVATE_', json.dumps(result))
        self.write_json({'site': 'alpha', 'data': [self.bill_row(8)], 'has_more': False,
                         'next_page': None, 'next_cursor': '', 'truncated': False})
        self.assertEqual(self.run_experiment(prefiltered=False)['verdict'], 'FALSIFIED')

    def test_partial_export_markers_apply_to_the_selected_site(self):
        self.record((2, 3, 5))
        current = self.bill_row(5, site='alpha')
        second = self.bill_row(8, site='beta', has_more=True)
        self.write_json([current, second])
        self.assertEqual(self.run_experiment()['verdict'], 'NOT_FALSIFIED')
        self.write_json([current, second | {'site': 'alpha', 'date': '2026-12-01'}])
        result = self.run_experiment()
        self.assert_not_comparable(result)
        self.assertEqual(result['observed_result']['unmatched'][0]['rows'], [{'row': 2}])
        self.bill = self.root / 'page.csv'
        for flag in ('0', 'false', 'TRUE', '1', 'unknown'):
            with self.subTest(flag=flag):
                self.bill.write_text(f'date,model,total_tokens,Has More\n{self.day},m,8,{flag}\n', encoding='utf-8')
                result = self.run_experiment()
                if flag in ('0', 'false'):
                    self.assertEqual(result['verdict'], 'FALSIFIED')
                else:
                    self.assert_not_comparable(result)
                    self.assertEqual(result['observed_result']['reason'], 'incomplete_bill_export')

    def test_json_cannot_supply_totals_on_a_declared_non_utc_calendar(self):
        self.record((2, 3, 5))
        for value in ('Asia/Shanghai', 'PRIVATE_ZONE', None, 0):
            for wrapped in (True, False):
                with self.subTest(value=value, wrapped=wrapped):
                    row = self.bill_row(8, site='alpha')
                    self.write_json({'rows': [row], 'timezone': value} if wrapped else row | {'timezone': value})
                    result = self.run_experiment(prefiltered=False)
                    self.assert_not_comparable(result)
                    self.assertEqual(result['observed_result']['reason'], 'invalid_bill_timezone')
                    self.assertNotIn('PRIVATE_ZONE', json.dumps(result, allow_nan=False))
                    self.assertEqual(result['response_hash'], hashlib.sha256(self.bill.read_bytes()).hexdigest())
        self.write_json({'rows': [self.bill_row(8, timezone='UTC')], 'site': 'alpha', 'time zone': 'UTC'})
        result = self.run_experiment(prefiltered=False)
        self.assertEqual(result['conditions']['bill_timezone'], 'UTC')
        self.assertEqual(result['verdict'], 'FALSIFIED')

    def test_csv_timezone_declaration_survives_date_filter_not_site_filter(self):
        self.record((2, 3, 5))
        self.bill = self.root / 'zoned.csv'
        header = 'site,date,model,total_tokens,Time Zone\n'
        current = f'alpha,{self.day},m,5,UTC\n'
        for site, zone in (('alpha', 'UTC+08:00'), ('alpha', ''), ('beta', 'UTC+08:00')):
            with self.subTest(site=site, zone=zone):
                self.bill.write_text(header + current + f'{site},2026-12-01,m,8,{zone}\n', encoding='utf-8')
                result = self.run_experiment(prefiltered=False)
                if site == 'beta':
                    self.assertEqual(result['verdict'], 'NOT_FALSIFIED')
                    self.assertEqual(result['conditions']['bill_timezone'], 'UTC')
                else:
                    self.assert_not_comparable(result)
                    self.assertEqual(result['observed_result']['unmatched'], [
                        {'side': 'bill', 'reason': 'invalid_bill_timezone', 'rows': [{'row': 2}]},
                    ])

    def test_json_row_timezone_cannot_leave_other_selected_rows_unscoped(self):
        self.record((2, 3, 5))
        current = self.bill_row(5, site='alpha')
        outside = self.bill_row(8, date='2026-12-01', site='alpha', timezone='UTC')
        for rows, missing in (([current, outside], 1), ([outside, current], 2)):
            with self.subTest(missing=missing):
                self.write_json(rows)
                result = self.run_experiment(prefiltered=False)
                self.assert_not_comparable(result)
                self.assertIsNone(result['conditions']['bill_timezone'])
                self.assertEqual(result['observed_result']['unmatched'], [
                    {'side': 'bill', 'reason': 'invalid_bill_timezone', 'rows': [{'row': missing}]},
                ])
        self.write_json({'site': 'alpha', 'time_zone': 'UTC', 'rows': [current, outside]})
        self.assertEqual(self.run_experiment(prefiltered=False)['verdict'], 'NOT_FALSIFIED')

    def test_same_bytes_different_parsers_have_different_conditions(self):
        self.record((2, 3, 5))
        self.write_json(self.bill_row(5))
        original = self.run_experiment()
        self.bill = self.bill.rename(self.root / 'bill.csv')
        other = self.run_experiment()
        self.assertEqual(original['conditions']['bill_format'], 'json')
        self.assertEqual(other['conditions']['bill_format'], 'csv')
        self.assertEqual(original['response_hash'], other['response_hash'])
        self.assertNotEqual(original['request_hash'], other['request_hash'])
        self.assertEqual(original['verdict'], 'NOT_FALSIFIED')
        self.assert_not_comparable(other)

    def test_matching_csv_and_record_contract(self):
        first = self.record((1000, 200, 1200))
        second = self.record((10, 24, 34), stamp='2026-12-02T12:00:01+00:00')
        self.record((8, 2, 10), site='beta')
        self.record((1, 2, 3), stamp='2026-12-01T23:59:59+00:00')
        self.bill = self.root / 'bill.CSV'
        self.bill.write_text('Usage Date,Model ID,Prompt Tokens,Completion Tokens,Site\n'
                             '2026-12-01T20:00:00-05:00,m,"1,010",224,alpha\n'
                             '2026-12-02,m,99,99,beta\n'
                             '2026-12-01,m,99,99,alpha\n', encoding='utf-8-sig')
        original = self.path.read_bytes()
        result = self.run_experiment(prefiltered=False)
        self.assertEqual(set(result), {'claim', 'experiment_id', 'protocol', 'conditions',
                                      'request_hash', 'response_hash', 'observed_result', 'verdict',
                                      'limitations', 'timestamp', 'rule_version'})
        self.assertEqual(result['verdict'], 'NOT_FALSIFIED')
        self.assertEqual(result['response_hash'], hashlib.sha256(self.bill.read_bytes()).hexdigest())
        self.assertRegex(result['request_hash'], r'^[0-9a-f]{64}$')
        self.assertEqual(self.run_experiment(prefiltered=False)['request_hash'], result['request_hash'])
        self.assertEqual(self.path.read_bytes(), original)
        self.assertEqual(result['conditions']['timezone'], 'UTC')
        self.assertEqual(datetime.fromisoformat(result['timestamp']).utcoffset().total_seconds(), 0)
        self.assertIn('有 0 token 尚未解释', result['observed_result']['conclusion'])
        self.assertEqual(result['observed_result']['unmatched'], [])
        usage = result['observed_result']['local_usage']
        summary = {'requests': 2, 'reported': 2, 'input_tokens': 1010,
                   'output_tokens': 224, 'total_tokens': 1234,
                   'known_rows': {'input_tokens': 2, 'output_tokens': 2, 'total_tokens': 2}}
        self.assertEqual(usage['by_model'], [summary | {'model': label_hash('m')}])
        self.assertEqual(usage['by_date'], [summary | {'date': self.day}])
        self.assertEqual([row['request_id'] for row in usage['by_request']], list(map(label_hash, (first, second))))
        self.assertFalse(result['observed_result']['comparisons'][0]['different'])
        json.dumps(result)

    def test_no_bill_labels_in_serialized_records(self):
        site = 'private-site-label'
        request_id = self.record((2, 3, 5), site=site)
        private = {'site': site, 'request_id': 'private-provider-id', 'api_key_env': 'PRIVATE_ENV_NAME'}
        for row, verdict in ((self.bill_row(5, relay_request_id=request_id, **private), 'NOT_FALSIFIED'),
                             (self.bill_row(6, 'private-model', **private), 'INCONCLUSIVE'),
                             (self.bill_row(7, 'private-model', date='private-date', **private), 'INCONCLUSIVE'),
                             (self.bill_row(-1, relay_request_id='private-local-id', **private), 'INCONCLUSIVE')):
            with self.subTest(row=row):
                self.write_json(row)
                result = self.run_experiment(site=site)
                self.assertEqual(result['verdict'], verdict)
                serialized = json.dumps(result)
                self.assertNotIn('private-', serialized)
                self.assertNotIn('PRIVATE_ENV_NAME', serialized)
                if verdict == 'INCONCLUSIVE':
                    self.assertTrue(result['observed_result']['unmatched'])

    def test_partial_sums_have_separate_coverage(self):
        self.record((2, 3, 5))
        self.record((None, 6, None))
        self.write_json(self.bill_row(5))
        result = self.run_experiment()
        self.assert_not_comparable(result)
        for grouping in ('by_date', 'by_model'):
            summary, = result['observed_result']['local_usage'][grouping]
            self.assertEqual(summary['known_rows'], {'input_tokens': 1, 'output_tokens': 2, 'total_tokens': 1})
            self.assertEqual((summary['input_tokens'], summary['output_tokens'], summary['total_tokens']),
                             (2, 9, 5))

    def test_model_labels_are_exact(self):
        self.record((2, 3, 5))
        self.record((1, 1, 2), model='m ')
        self.write_json(self.bill_row(7))
        result = self.run_experiment()
        self.assertEqual(result['verdict'], 'INCONCLUSIVE')
        self.assertEqual([group['model'] for group in result['observed_result']['local_usage']['by_model']],
                         list(map(label_hash, ('m', 'm '))))
        self.write_json([self.bill_row(5), self.bill_row(2, 'm ')])
        self.assertEqual(self.run_experiment()['verdict'], 'NOT_FALSIFIED')

    def test_signed_differences_do_not_cancel(self):
        self.record((1, 9, 10))
        self.record((2, 8, 10), model='n')
        self.write_json({'records': [self.bill_row(15), self.bill_row(5, 'n')]})
        result = self.run_experiment()
        self.assertEqual(result['verdict'], 'FALSIFIED')
        observed = result['observed_result']
        self.assertEqual([row['delta_tokens'] for row in observed['comparisons']], [5, -5])
        self.assertTrue(all(row['different'] for row in observed['comparisons']))
        self.assertEqual(observed['unexplained_tokens'], 10)
        self.assertIn('有 10 token 尚未解释', observed['conclusion'])
        for factor in ('缓存 token', '计费口径', '账单周期', '未记录请求'):
            self.assertIn(factor, ' '.join(result['limitations']))

    def test_unmatched_and_unplaced_records_are_reported(self):
        self.record((3, 2, 5), model='only-local')
        self.record((3, 2, 5))
        self.write_json([self.bill_row(9), self.bill_row(4, 'only-bill'),
                         self.bill_row(2, date='not a date'), self.bill_row(2, model=None), 14])
        result = self.run_experiment()
        self.assertEqual(result['verdict'], 'INCONCLUSIVE')
        observed = result['observed_result']
        self.assertIsNone(observed['unexplained_tokens'])
        self.assertEqual({group['reason'] for group in observed['unmatched']},
                         {'missing_local', 'missing_bill', 'invalid_date', 'missing_model',
                          'invalid_bill_row', 'unplaced_rows'})

    def test_request_mode_uses_local_id_and_does_not_fall_back(self):
        request_id = self.record((0, 0, 0))
        self.write_json(self.bill_row('0', request_id='provider-id', relay_request_id=request_id))
        result = self.run_experiment(match_by='request')
        self.assertEqual(result['verdict'], 'NOT_FALSIFIED')
        self.assertEqual(result['observed_result']['comparisons'][0]['request_id'], label_hash(request_id))
        for fields, reasons in (
            ({'request_id': 'provider-id'}, {'missing_bill', 'missing_local'}),
            ({}, {'missing_bill', 'missing_request_id'}),
        ):
            with self.subTest(fields=fields):
                self.write_json(self.bill_row(0, **fields))
                result = self.run_experiment(match_by='request')
                self.assertEqual(result['verdict'], 'INCONCLUSIVE')
                self.assertEqual({group['reason'] for group in result['observed_result']['unmatched']}, reasons)

    def test_legacy_usage_has_no_request_id(self):
        self.path = self.root / 'legacy.sqlite3'
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute(USAGE)
            db.execute('INSERT INTO usage VALUES (?,?,?,?,?,?,?,?)',
                       (self.day, 'alpha', 'm', 200, 'ok', 1, 1, 2))
        self.write_json(self.bill_row(2, request_id='provider-id'))
        result = self.run_experiment()
        self.assertEqual(result['verdict'], 'NOT_FALSIFIED')
        self.assertIsNone(result['observed_result']['local_usage']['by_request'][0]['request_id'])
        self.assertEqual(self.run_experiment(match_by='request')['verdict'], 'INCONCLUSIVE')

    def test_legacy_conflicting_total_is_not_comparable(self):
        self.path = self.root / 'legacy.sqlite3'
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute(USAGE)
            db.execute('INSERT INTO usage VALUES (?,?,?,?,?,?,?,?)',
                       (self.day, 'alpha', 'm', 200, 'ok', 2, 3, 10))
        self.write_json(self.bill_row(10))
        result = self.run_experiment()
        self.assertEqual(result['verdict'], 'INCONCLUSIVE')
        observed = result['observed_result']
        self.assertIsNone(observed['unexplained_tokens'])
        self.assertIsNone(observed['local_usage']['by_model'][0]['total_tokens'])
        self.assertEqual(observed['unmatched'][0]['local_rows'][0]['problem'],
                         'inconsistent_ledger_total_tokens')

    def test_multiple_days_are_summarized_and_compared_separately(self):
        self.record((2, 1, 3))
        self.record((3, 3, 6), stamp='2026-12-03T12:00:00+00:00')
        self.write_json({'data': [self.bill_row(3, api_key_env='RELAY_SAMPLE_KEY'),
                                  self.bill_row(8, date='2026-12-03')]})
        result = self.run_experiment(end_date='2026-12-03')
        observed = result['observed_result']
        self.assertEqual(result['verdict'], 'FALSIFIED')
        self.assertEqual([row['delta_tokens'] for row in observed['comparisons']], [0, 2])
        self.assertEqual([row['total_tokens'] for row in observed['local_usage']['by_date']], [3, 6])
        self.assertEqual(observed['local_usage']['by_model'][0]['total_tokens'], 9)
        self.assertNotIn('RELAY_SAMPLE_KEY', json.dumps(result))

    def test_identical_attempts_are_not_assigned_request_ids(self):
        first = self.record((1, 1, 2))
        second = self.record((1, 1, 2))
        self.write_json([self.bill_row(2, request_id=first, row_type='request'),
                         self.bill_row(2, request_id=second, row_type='request')])
        result = self.run_experiment()
        self.assertEqual(result['verdict'], 'NOT_FALSIFIED')
        self.assertEqual([row['request_id'] for row in result['observed_result']['local_usage']['by_request']],
                         [None, None])
        self.assertEqual(self.run_experiment(match_by='request')['verdict'], 'INCONCLUSIVE')

    def test_surplus_identical_usage_cannot_supply_a_delta(self):
        first = self.record((2, 3, 5))
        second = self.record((2, 3, 5))
        self.write_json(self.bill_row(10))
        self.assertEqual(self.run_experiment()['verdict'], 'NOT_FALSIFIED')
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute('DELETE FROM requests WHERE request_id=?', (second,))
        for total in (5, 10):
            with self.subTest(total=total):
                self.write_json(self.bill_row(total))
                result = self.run_experiment()
                self.assert_not_comparable(result)
                observed = result['observed_result']
                self.assertEqual(observed['inconsistent_ledger_requests'], [label_hash(first)])
                self.assertEqual(observed['unmatched'][0]['reason'], 'incomplete_ledger_coverage')
                self.assertEqual(len(observed['local_usage']['by_request']), 2)

    def test_mixed_or_unknown_rows_are_not_added_even_with_unique_ids(self):
        self.record((2, 3, 5))
        self.record((0, 0, 0))
        for first, second in (({}, {}), ({'row_type': 'subtotal'}, {'row_type': 'request'}),
                              ({'row_type': 'summary'}, {'row_type': 'request'}),
                              ({'row_type': 'request'}, {}), ({'row_type': 'other'}, {'row_type': 'other'})):
            with self.subTest(first=first, second=second):
                self.write_json([self.bill_row(5, request_id='first', **first),
                                 self.bill_row(5, request_id='second', **second)])
                self.assert_not_comparable(self.run_experiment())

    def test_request_rows_require_distinct_ids_and_equal_coverage(self):
        self.record((2, 3, 5))
        self.record((1, 1, 2))
        first = self.bill_row(5, request_id='first', row_type='request')
        second = self.bill_row(2, request_id='second', row_type='request')
        for rows in ([first], [first, first], [first, second | {'request_id': None}],
                     [first, second | {'request_id': 'first '}], [self.bill_row(5, request_id='first')]):
            with self.subTest(rows=rows):
                self.write_json(rows)
                self.assert_not_comparable(self.run_experiment())
        self.write_json([first, second])
        result = self.run_experiment()
        self.assertEqual(result['verdict'], 'NOT_FALSIFIED')
        self.assertEqual(result['conditions']['bill_granularity'], 'request')
        self.assertEqual(result['conditions']['request_mapping'], 'provider_id_count')
        self.assertIn('行数相同不代表请求一一对应', ''.join(result['limitations']))
        self.assertNotIn('second', json.dumps(result))

    def test_invalid_id_does_not_remove_a_row_from_its_known_group(self):
        self.record((2, 3, 5))
        for row_type in ('request', 'summary'):
            with self.subTest(row_type=row_type):
                self.write_json([self.bill_row(7, row_type=row_type, request_id='first'),
                                 self.bill_row(1, row_type=row_type, request_id=123)])
                result = self.run_experiment()
                self.assert_not_comparable(result)
                group, = result['observed_result']['unmatched']
                self.assertEqual(group['bill_rows'], [{'row': 1}, {'row': 2, 'problem': 'invalid_request_id'}])

    def test_provider_id_conflicts_are_not_hidden_by_local_mapping(self):
        first = self.record((2, 3, 5))
        second = self.record((1, 1, 2))
        self.write_json([self.bill_row(5, request_id='duplicate', relay_request_id=first),
                         self.bill_row(5, request_id='duplicate', relay_request_id=second)])
        for match_by in ('day_model', 'request'):
            with self.subTest(match_by=match_by):
                result = self.run_experiment(match_by=match_by)
                self.assert_not_comparable(result)
                self.assertNotIn('duplicate', json.dumps(result))

    def test_wrapper_granularity_and_row_granularity_must_agree(self):
        self.record((2, 3, 5))
        self.record((1, 1, 2))
        rows = [self.bill_row(5, request_id='first'), self.bill_row(2, request_id='second')]
        self.write_json({'site': 'alpha', 'row_type': 'request', 'rows': rows})
        self.assertEqual(self.run_experiment()['verdict'], 'NOT_FALSIFIED')
        self.write_json({'site': 'alpha', 'row_type': 'summary', 'rows': [
            row | {'row_type': 'request'} for row in rows]})
        self.assert_not_comparable(self.run_experiment())

    def test_csv_short_request_mapping_is_not_replaced_by_provider_id(self):
        first = self.record((2, 3, 5))
        second = self.record((1, 1, 2))
        self.bill = self.root / 'details.csv'
        self.bill.write_text('date,model,total_tokens,site,row_type,request_id,relay_request_id\n'
                             f'{self.day},m,5,alpha,request,one,{first}\n'
                             f'{self.day},m,2,alpha,request,{second}\n', encoding='utf-8')
        result = self.run_experiment(prefiltered=False)
        self.assert_not_comparable(result)
        self.assertEqual(result['conditions']['request_mapping'], 'relay_request_id')

    def test_mapped_request_coverage_before_day_model_aggregation(self):
        first = self.record((2, 3, 5))
        second = self.record((1, 1, 2))
        one = self.bill_row(5, relay_request_id=first)
        two = self.bill_row(2, relay_request_id=second)
        for rows in ([one], [one, two | {'relay_request_id': 'wrong'}],
                     [one, self.bill_row(2, request_id=second)], [one, one],
                     [one, two | {'relay_request_id': '', 'request_id': second}]):
            with self.subTest(rows=rows):
                self.write_json(rows)
                self.assert_not_comparable(self.run_experiment())
        self.write_json([one])
        partial = self.run_experiment(match_by='request')
        self.assertEqual(partial['verdict'], 'INCONCLUSIVE')
        self.assertEqual(partial['observed_result']['unexplained_tokens'], 0)
        self.write_json([two, one | {'total_tokens': 6}])
        result = self.run_experiment()
        self.assertEqual(result['conditions']['request_mapping'], 'relay_request_id')
        self.assertEqual(result['verdict'], 'FALSIFIED')
        self.assertEqual(result['observed_result']['unexplained_tokens'], 1)
        self.write_json(self.bill_row(7, row_type='summary'))
        summary = self.run_experiment()
        self.assertEqual(summary['conditions']['bill_granularity'], 'summary')
        self.assertEqual(summary['verdict'], 'NOT_FALSIFIED')

    def test_single_component_cannot_exceed_bill_total(self):
        self.record((None, None, 5))
        for component in ('input_tokens', 'output_tokens'):
            with self.subTest(component=component):
                self.write_json(self.bill_row(3, **{component: 4}))
                result = self.run_experiment()
                self.assert_not_comparable(result)
                row, = result['observed_result']['unmatched'][0]['bill_rows']
                self.assertEqual(row, {'row': 1, 'problem': 'inconsistent_total_tokens'})
        self.write_json(self.bill_row(5, output_tokens=5))
        self.assertEqual(self.run_experiment()['verdict'], 'NOT_FALSIFIED')

    def test_single_component_cannot_exceed_ledger_total(self):
        for component in ('input_tokens', 'output_tokens'):
            self.record((4, None, 4) if component == 'input_tokens' else (None, 4, 4), model=component)
        with closing(sqlite3.connect(self.path)) as db, db:
            for table in ('requests', 'usage'):
                db.execute(f'UPDATE {table} SET total_tokens=3')
        self.write_json([self.bill_row(5, 'input_tokens'), self.bill_row(5, 'output_tokens')])
        result = self.run_experiment()
        self.assert_not_comparable(result)
        for row in result['observed_result']['local_usage']['by_request']:
            self.assertEqual(row['problem'], 'inconsistent_ledger_total_tokens')
            self.assertIsNone(row['total_tokens'])
        for row in summary(self.path)['model']:
            self.assertEqual(row['reported'], 0)
            self.assertIsNone(row['total_tokens'])

    def test_terminal_usage_conflicts_do_not_reach_a_verdict(self):
        for index, fields in enumerate((
            {'usage': {'input_tokens': 6, 'total_tokens': 5}},
            {'usage': {'output_tokens': 6, 'total_tokens': 5}},
            {'usage': {'input_tokens': -1, 'total_tokens': 5}},
            {'usage': {'output_tokens': True, 'total_tokens': 5}},
            {'usage': {'input_tokens': '2', 'output_tokens': 3, 'total_tokens': 5}},
            {'usage': {'total_tokens': 8}, 'response': {'usage': {'total_tokens': 5}}},
            {'usage': {'input_tokens': 6}, 'response': {'usage': {'total_tokens': 5}}},
            {'usage': {'output_tokens': 2}, 'response': {'usage': {'input_tokens': 2, 'total_tokens': 5}}},
        )):
            with self.subTest(fields=fields):
                event = json.dumps({'type': 'response.completed', **fields}).encode()
                stream = Events()
                stream.feed(b'data: ' + event + b'\n\n')
                self.assertEqual(stream.finish(), 'ok')
                site = f'case-{index}'
                self.record(stream.usage, site=site)
                for total in (5, 8):
                    self.write_json(self.bill_row(total))
                    self.assert_not_comparable(self.run_experiment(site=site))
                self.assertIsNone(stream.usage[2])
        self.assertEqual(summary(self.path)['day'][0]['reported'], 0)

    def test_compatible_terminal_counts_keep_the_primary_snapshot(self):
        primary = {'input_tokens': 2, 'total_tokens': 5}
        for extra in ({'output_tokens': 3}, {'input_tokens': 2, 'total_tokens': 5}, {}, None):
            with self.subTest(extra=extra):
                self.assertEqual(tokens({'response': {'usage': primary}, 'usage': extra}), (2, None, 5))
        self.assertEqual(tokens({'usage': {'input_tokens': 0, 'total_tokens': 0}}), (0, None, 0))

    def test_inconsistent_new_event_cannot_consume_a_reservation(self):
        request = self.ledger.begin_request('sample', 'operation', 'a' * 64, 'alpha', 'm')['request_id']
        for counts in ((4, None, 3), (None, 4, 3), (2, 3, 4)):
            for identity in (None, request):
                with self.subTest(counts=counts, identity=identity), self.assertRaises(ValueError):
                    self.ledger.record('alpha', 'm', 200, 'ok', counts, request_id=identity)
        self.assertEqual(self.ledger.get_request('sample', 'operation')['state'], 'pending')
        self.assertEqual(self.ledger.pending_events(), [])
        self.assertEqual(summary(self.path)['day'], [])
        self.ledger.record('alpha', 'm', 200, 'ok', (None, 4, 4), request_id=request)
        self.assertEqual(summary(self.path)['day'][0]['total_tokens'], 4)

    def test_summary_and_experiment_use_the_same_utc_day(self):
        self.record((2, 3, 5), stamp='2026-12-01T23:00:00-02:00')
        self.record((0, 0, 0), stamp='2026-12-03T00:30:00+01:00')
        self.write_json(self.bill_row(5))
        result = self.run_experiment()
        self.assertEqual(result['verdict'], 'NOT_FALSIFIED')
        day, = summary(self.path)['day']
        self.assertEqual((day['day'], day['requests'], day['total_tokens']), (self.day, 2, 5))

    def test_recovery_rejects_incoherent_events_and_rolls_back_the_batch(self):
        first = self.ledger.queue_event('alpha', 'm', 200, 'ok', (2, 3, 5))
        second = self.ledger.queue_event('alpha', 'm', 0, 'UNKNOWN', (None, None, None))
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("UPDATE requests SET state='completed', stamp='2099-01-01' WHERE request_id=?", (second,))
        with self.assertRaises(sqlite3.DatabaseError) as caught:
            self.ledger.reconcile()
        self.assertIn(second, str(caught.exception.__notes__))
        self.assertEqual(len(self.ledger.pending_events()), 2)
        self.assertEqual(summary(self.path)['day'], [])
        self.assertEqual(self.ledger.reconcile(request_id=first), 1)
        self.assertEqual(self.ledger.reconcile(request_id=first), 0)
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("UPDATE requests SET state='unknown' WHERE request_id=?", (second,))
        self.assertEqual(self.ledger.reconcile(), 1)
        self.assertEqual(self.ledger.reconcile(), 0)
        self.assertEqual(summary(self.path)['model'][0]['requests'], 2)

    def test_retry_does_not_acknowledge_an_incoherent_recorded_outcome(self):
        request = self.record((2, 3, 5))
        for change in ("state='unknown'", "state='completed', stamp='invalid'"):
            with self.subTest(change=change):
                with closing(sqlite3.connect(self.path)) as db, db:
                    db.execute(f'UPDATE requests SET {change}')
                with self.assertRaises(sqlite3.DatabaseError):
                    self.ledger.record('alpha', 'm', 200, 'ok', (2, 3, 5), request_id=request)
                self.assertEqual(summary(self.path)['model'][0]['requests'], 1)

    def test_read_only_v1_then_upgrade_and_apply_once(self):
        self.path = self.root / 'v1.sqlite3'
        event = 'e' * 32
        with closing(sqlite3.connect(self.path)) as db, db:
            for statement in (USAGE, REQUESTS, PENDING, 'PRAGMA user_version=1'):
                db.execute(statement)
            db.execute('''INSERT INTO requests(request_id,created_at,stamp,state,site,model,status,result,
                          input_tokens,output_tokens,total_tokens) VALUES (?,?,?,'completed','alpha','m',
                          200,'ok',2,3,5)''', (event, self.day, self.day))
        self.write_json(self.bill_row(5, relay_request_id=event))
        original = self.path.read_bytes()
        self.assert_not_comparable(self.run_experiment(match_by='request'))
        self.assertEqual(summary(self.path)['day'], [])
        self.assertEqual(self.path.read_bytes(), original)
        upgraded = Ledger(self.path)
        self.assertEqual(upgraded.reconcile(request_id=event), 1)
        self.assertEqual(Ledger(self.path).reconcile(), 0)
        upgraded.record('alpha', 'm', 200, 'ok', (2, 3, 5), request_id=event)
        self.assertEqual(summary(self.path)['model'][0]['requests'], 1)
        self.assertEqual(self.run_experiment(match_by='request')['verdict'], 'NOT_FALSIFIED')

    def test_foreign_database_with_application_id_is_not_initialized(self):
        path = self.root / 'foreign.sqlite3'
        with closing(sqlite3.connect(path)) as db, db:
            db.execute('PRAGMA application_id=12345')
        original = path.read_bytes()
        with self.assertRaises(sqlite3.DatabaseError):
            Ledger(path)
        self.assertEqual(path.read_bytes(), original)

    def test_replaced_ledger_cannot_supply_a_snapshot(self):
        self.record((2, 3, 5))
        self.write_json(self.bill_row(8))
        other = self.root / 'other.sqlite3'
        Ledger(other)

        @contextmanager
        def swap_at_close(path):
            with connection(path) as db:
                yield db
            other.replace(path)

        with patch('relay_manager.reconcile.connection', swap_at_close):
            result = self.run_experiment()
        self.assert_not_comparable(result)
        self.assertEqual(result['observed_result']['reason'], 'ledger_changed_during_read')
        self.assertIsNone(result['request_hash'])
        self.assertIsNone(result['response_hash'])

    def test_corrupt_event_id_is_not_interpolated_into_recovery_errors(self):
        self.ledger.queue_event('alpha', 'm', 200, 'ok', (2, 3, 5))
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("UPDATE requests SET request_id='PRIVATE_ID', total_tokens=-1")
        with self.assertRaises((ValueError, sqlite3.DatabaseError)) as caught:
            self.ledger.reconcile()
        self.assertNotIn('PRIVATE_ID', str(caught.exception.__notes__))
        self.assertEqual(summary(self.path)['model'], [])

    def test_key_iterators_cover_every_field_and_every_recovery_event(self):
        def keys():
            return iter(('private-marker',))

        with self.assertRaises(sqlite3.DatabaseError):
            self.ledger.begin_request('sample', None, 'a' * 64, 'alpha', 'private-marker', keys())
        with self.assertRaises(sqlite3.DatabaseError):
            self.ledger.record('alpha', 'm', 200, 'private-marker', (2, 3, 5), keys())
        self.assertNotIn(b'private-marker', self.path.read_bytes())
        self.ledger.queue_event('alpha', 'm', 200, 'ok', (2, 3, 5))
        self.ledger.queue_event('alpha', 'rotated-model', 200, 'ok', (2, 3, 5))
        with self.assertRaises(sqlite3.DatabaseError):
            self.ledger.reconcile(keys=iter(('rotated-model',)))
        self.assertEqual(summary(self.path)['day'], [])
        self.assertEqual(self.ledger.reconcile(), 2)
        with self.assertRaises(sqlite3.DatabaseError):
            summary(self.path, keys=iter(('rotated-model',)))

    def test_ambiguous_bill_does_not_create_a_token_delta(self):
        request_id = self.record((1, 1, 2))
        for rows in ([self.bill_row(2)] * 2,
                     [self.bill_row(2), self.bill_row(2, request_id=request_id)],
                     [self.bill_row(2, request_id=request_id)] * 2):
            with self.subTest(rows=rows):
                self.write_json(rows)
                result = self.run_experiment()
                self.assertEqual(result['verdict'], 'INCONCLUSIVE')
                observed = result['observed_result']
                self.assertIsNone(observed['unexplained_tokens'])
                self.assertEqual(observed['unmatched'][0]['reason'], 'ambiguous_bill_rows')

    def test_unknown_invalid_and_inconsistent_counts_are_not_zero(self):
        self.record((None, None, None), model='unknown')
        self.record((0, 0, 0))
        for bill_row in (self.bill_row(True), self.bill_row(-1), self.bill_row(0.5),
                         self.bill_row(1, input_tokens=0, output_tokens=0), self.bill_row(None),
                         self.bill_row(0, tokens=10)):
            with self.subTest(bill_row=bill_row):
                self.write_json([bill_row, self.bill_row(0, 'unknown')])
                result = self.run_experiment()
                self.assertEqual(result['verdict'], 'INCONCLUSIVE')
                observed = result['observed_result']
                self.assertIsNone(observed['unexplained_tokens'])
                self.assertEqual([group['reason'] for group in observed['unmatched']],
                                 ['incomplete_token_counts'] * 2)

    def test_pending_outcomes_are_not_double_counted_or_written(self):
        self.record((0, 2, 2))
        with patch('relay_manager.ledger.datetime', wraps=datetime) as clock:
            clock.now.return_value = datetime.fromisoformat(f'{self.day}T13:30:00+00:00')
            pending = self.ledger.begin_request('sample', None, 'b' * 64, 'alpha', 'm')['request_id']
            queued = self.ledger.queue_event('alpha', 'm', 200, 'ok', (1, 2, 3))
            not_sent = self.ledger.begin_request('sample', None, 'c' * 64, 'alpha', 'm')['request_id']
            self.ledger.mark_not_sent(not_sent)
        self.write_json([self.bill_row(2)])
        result = self.run_experiment()
        self.assertEqual(result['verdict'], 'INCONCLUSIVE')
        observed = result['observed_result']
        self.assertEqual(observed['local_usage']['by_model'][0]['total_tokens'], 2)
        self.assertEqual({row['request_id'] for row in observed['pending']}, set(map(label_hash, (pending, queued))))
        self.assertIsNone(observed['unexplained_tokens'])
        self.assertEqual([row['request_id'] for row in self.ledger.pending_events()], [queued])

    def test_acknowledged_request_missing_from_usage_is_not_silently_ignored(self):
        self.record((0, 2, 2))
        missing = self.record((0, 3, 3))
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute('DELETE FROM usage WHERE total_tokens=3')
        self.write_json(self.bill_row(2))
        result = self.run_experiment()
        self.assertEqual(result['verdict'], 'INCONCLUSIVE')
        self.assertEqual(result['observed_result']['inconsistent_ledger_requests'], [label_hash(missing)])
        self.assertIsNone(result['observed_result']['unexplained_tokens'])

    def test_unbound_pending_request_can_overlap_later_days(self):
        self.record((2, 3, 5))
        self.write_json(self.bill_row(8))
        with patch('relay_manager.ledger.datetime', wraps=datetime) as clock:
            clock.now.return_value = datetime.fromisoformat('2026-12-03T00:00:00+00:00')
            future = self.ledger.begin_request('sample', None, 'a' * 64)['request_id']
            self.assertEqual(self.run_experiment()['verdict'], 'FALSIFIED')
            clock.now.return_value = datetime.fromisoformat('2026-12-01T23:59:59+00:00')
            earlier = self.ledger.begin_request('sample', None, 'b' * 64)['request_id']
        result = self.run_experiment()
        self.assert_not_comparable(result)
        pending, = result['observed_result']['pending']
        self.assertEqual(pending['request_id'], label_hash(earlier))
        self.assertNotIn(earlier, json.dumps(result))
        self.assertNotIn(future, json.dumps(result))

    def test_malformed_pending_site_is_not_an_unbound_or_settled_request(self):
        self.record((2, 3, 5))
        self.write_json(self.bill_row(5))
        with patch('relay_manager.ledger.datetime', wraps=datetime) as clock:
            clock.now.return_value = datetime.fromisoformat('2026-12-01T23:59:59Z')
            self.ledger.begin_request('sample', None, 'b' * 64, 'alpha', 'm')
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("UPDATE requests SET site='' WHERE state='pending'")
        result = self.run_experiment()
        self.assert_not_comparable(result)
        self.assertEqual(result['observed_result']['reason'], 'invalid_ledger_site')
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("UPDATE requests SET stamp='2026-12-03T00:00:00Z' WHERE state='pending'")
        self.assert_not_comparable(self.run_experiment())
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("UPDATE requests SET created_at=stamp WHERE state='pending'")
        self.assertEqual(self.run_experiment()['verdict'], 'NOT_FALSIFIED')

    def test_corrupt_reservation_is_not_silently_overwritten(self):
        self.record((2, 3, 5))
        self.write_json(self.bill_row(8))
        with patch('relay_manager.ledger.datetime', wraps=datetime) as clock:
            clock.now.return_value = datetime.fromisoformat('2026-12-01T23:59:59Z')
            request = self.ledger.begin_request('sample', 'pending', 'a' * 64, 'alpha', 'm')['request_id']
        for change in ("stamp='2026-12-03'", 'total_tokens=2'):
            with self.subTest(change=change):
                with closing(sqlite3.connect(self.path)) as db, db:
                    db.execute(f"UPDATE requests SET {change} WHERE state='pending'")
                self.assert_not_comparable(self.run_experiment())
                with self.assertRaises(sqlite3.DatabaseError):
                    self.ledger.mark_not_sent(request)
                with self.assertRaises(sqlite3.DatabaseError):
                    self.ledger.queue_event('alpha', 'm', 200, 'ok', (2, 3, 5), request_id=request)
                self.assertEqual(self.ledger.get_request('sample', 'pending')['state'], 'pending')
                with closing(sqlite3.connect(self.path)) as db, db:
                    db.execute("UPDATE requests SET stamp=created_at, total_tokens=NULL WHERE state='pending'")

    def test_impossible_outcomes_are_not_evidence_of_token_usage(self):
        self.record((2, 3, 5))
        self.write_json(self.bill_row(8))
        for status, outcome in ((0, 'ok'), (500, 'ok'), (0, 'connect_failed'), (200, 'tls_error'),
                                (-1, 'error'), (200, '   ')):
            with self.subTest(status=status, outcome=outcome):
                with closing(sqlite3.connect(self.path)) as db, db:
                    for table in ('usage', 'requests'):
                        db.execute(f'UPDATE {table} SET status=?, result=?', (status, outcome))
                result = self.run_experiment()
                self.assert_not_comparable(result)
                self.assertEqual(result['observed_result']['unmatched'][0]['reason'], 'invalid_ledger_outcome')
                with self.assertRaises(sqlite3.DatabaseError):
                    summary(self.path)
                with self.assertRaises(ValueError):
                    self.ledger.queue_event('alpha', 'm', status, outcome, (2, 3, 5))

    def test_large_integers_are_summed_exactly(self):
        total = 2**63 - 1
        self.record((total, 0, total))
        self.record((0, total, total))
        self.write_json(self.bill_row(total * 2 + 1))
        result = self.run_experiment()
        self.assertEqual(result['verdict'], 'FALSIFIED')
        self.assertEqual(result['observed_result']['unexplained_tokens'], 1)

    def test_unavailable_malformed_and_empty_sources(self):
        result = self.run_experiment()
        self.assertEqual(result['verdict'], 'NOT_RUN')
        self.assertEqual(result['observed_result']['reason'], 'bill_unavailable')
        self.bill.write_text('{"rows": "bad"}', encoding='utf-8')
        result = self.run_experiment()
        self.assertEqual(result['verdict'], 'INCONCLUSIVE')
        self.assertEqual(result['observed_result']['reason'], 'unreadable_bill_format')
        self.write_json([])
        self.assertEqual(self.run_experiment()['verdict'], 'INCONCLUSIVE')
        self.path = self.root / 'missing.sqlite3'
        result = self.run_experiment()
        self.assertEqual(result['verdict'], 'NOT_RUN')
        self.assertEqual(result['observed_result']['reason'], 'ledger_unavailable')
        self.assertFalse(self.path.exists())

    def test_invalid_scope_is_not_run(self):
        for options in ({'start_date': '2026-12-03'}, {'end_date': '2026-02-30'},
                        {'site': ''}, {'match_by': 'date'}, {'start_date': '20261202'},
                        {'prefiltered': 'false'}, {'site': '\ud800'}, {'site': 'a\0b'},
                        {'match_by': ['request']}):
            with self.subTest(options=options):
                result = self.run_experiment(**options)
                self.assertEqual(result['verdict'], 'NOT_RUN')
                self.assertEqual(result['observed_result']['reason'], 'invalid_conditions')
                self.assertIsNone(result['request_hash'])
                self.assertIsNone(result['response_hash'])

    def test_unplaced_evidence_only_blocks_compatible_groups(self):
        self.record((2, 3, 5))
        self.record((1, 1, 2), model='n')
        self.record((1, 1, 2), stamp='2026-12-03T12:00:00+00:00')
        good = [self.bill_row(8), self.bill_row(3, 'n'), self.bill_row(2, date='2026-12-03')]
        for bad, expected in (
            (self.bill_row(1, model=None), [('2026-12-03', 0)]),
            (self.bill_row(1, date='bad'), [(self.day, 1)]),
            (self.bill_row(1, model_id='n'), [('2026-12-03', 0)]),
            (self.bill_row(1, date='2026-12-03', day=self.day), [(self.day, 1)]),
            (['malformed row'], []),
        ):
            with self.subTest(bad=bad):
                self.write_json(good + [bad])
                result = self.run_experiment(end_date='2026-12-03')
                self.assertEqual(result['verdict'], 'INCONCLUSIVE')
                self.assertEqual([(row['date'], row['delta_tokens'])
                                  for row in result['observed_result']['comparisons']], expected)

    def test_missing_mapping_cannot_hide_an_extra_row_in_request_mode(self):
        first = self.record((2, 3, 5))
        second = self.record((1, 1, 2), model='n')
        self.write_json([self.bill_row(9, relay_request_id=first),
                         self.bill_row(1, relay_request_id=123),
                         self.bill_row(2, 'n', relay_request_id=second)])
        result = self.run_experiment(match_by='request')
        self.assertEqual(result['verdict'], 'INCONCLUSIVE')
        self.assertEqual([row['request_id'] for row in result['observed_result']['comparisons']],
                         [label_hash(second)])

    def test_mapping_declared_outside_period_cannot_downgrade(self):
        request = self.record((2, 3, 5))
        self.write_json([self.bill_row(8, request_id=request),
                         self.bill_row(1, date='2026-12-01', relay_request_id='old')])
        result = self.run_experiment(match_by='request')
        self.assert_not_comparable(result)
        self.assertEqual(result['conditions']['request_mapping'], 'relay_request_id')

    def test_duplicate_request_ids_cannot_be_hidden_outside_period(self):
        request = self.record((2, 3, 5))
        for field, value in (('request_id', 'provider'), ('relay_request_id', request)):
            with self.subTest(field=field):
                current = self.bill_row(8, request_id='provider', relay_request_id=request)
                old = self.bill_row(1, date='2026-12-01', **{field: value})
                self.write_json([current, old])
                self.assert_not_comparable(self.run_experiment())
                self.write_json([current | {'site': 'alpha'}, old | {'site': 'beta'}])
                self.assertEqual(self.run_experiment()['verdict'], 'FALSIFIED')

    def test_invalid_request_ids_outside_period_do_not_bypass_site_wide_checks(self):
        request = self.record((2, 3, 5))
        current = self.bill_row(8, site='alpha', request_id='provider', relay_request_id=request)
        for field, value in (('request_id', 'provider '), ('relay_request_id', request + '\ufe0f')):
            with self.subTest(field=field):
                old = self.bill_row(1, date='2026-12-01', site='alpha', **{field: value})
                self.write_json([current, old])
                result = self.run_experiment()
                self.assert_not_comparable(result)
                self.assertEqual(result['observed_result']['unmatched'], [
                    {'side': 'bill', 'reason': 'invalid_request_id', 'rows': [{'row': 2}]},
                ])
                self.write_json([current, old | {'site': 'beta'}])
                self.assertEqual(self.run_experiment()['verdict'], 'FALSIFIED')

    def test_bill_wrapper_cannot_discard_its_own_usage_fields(self):
        self.record((2, 3, 5))
        for field, value in (('total_tokens', 0), ('date', self.day), ('request_id', 'extra')):
            with self.subTest(field=field):
                self.write_json({'site': 'alpha', 'rows': [self.bill_row(8)], field: value})
                result = self.run_experiment()
                self.assert_not_comparable(result)
                self.assertEqual(result['observed_result']['reason'], 'ambiguous_bill_container')

    def test_nested_bill_containers_cannot_masquerade_as_rows(self):
        self.record((2, 3, 5))
        for field in ('rows', 'records', 'usage', 'data'):
            with self.subTest(field=field):
                nested = self.bill_row(8, **{field: [self.bill_row(5)]})
                self.write_json({'site': 'alpha', 'rows': [nested]})
                result = self.run_experiment()
                self.assert_not_comparable(result)
                self.assertEqual(result['observed_result']['reason'], 'ambiguous_bill_container')

    def test_row_type_declaration_cannot_disappear_with_date_filter(self):
        self.record((2, 3, 5))
        old = self.bill_row(1, date='2026-12-01', row_type='request', request_id='old')
        self.write_json([self.bill_row(8), old])
        self.assert_not_comparable(self.run_experiment())
        self.write_json([self.bill_row(8, site='alpha'), old | {'site': 'beta'}])
        self.assertEqual(self.run_experiment()['verdict'], 'FALSIFIED')

    def test_out_of_period_row_type_cannot_conflict_with_selected_layout(self):
        self.record((2, 3, 5))
        current = self.bill_row(8, site='alpha', row_type='summary')
        for row_type in ('request', 'subtotal', None, []):
            with self.subTest(row_type=row_type):
                older = self.bill_row(1, date='2026-12-01', site='alpha', row_type=row_type)
                self.write_json([current, older])
                result = self.run_experiment(prefiltered=False)
                self.assert_not_comparable(result)
                self.assertEqual(result['observed_result']['reason'], 'invalid_bill_granularity')
                self.assertEqual(result['observed_result']['unmatched'][0]['rows'], [{'row': 2}])
                self.write_json([current, older | {'site': 'beta'}])
                self.assertEqual(self.run_experiment(prefiltered=False)['verdict'], 'FALSIFIED')

    def test_csv_checks_granularity_of_rows_outside_the_utc_period(self):
        self.record((2, 3, 5))
        self.bill = self.root / 'types.csv'
        header = 'site,timestamp,model,total_tokens,row_type,note\r\n'
        current = 'alpha,2026-12-02T00:15:00Z,m,8,summary,"note\r\ncontinued"\r\n'
        older = 'alpha,2026-12-02T00:30:00+01:00,m,1,{},note\r\n'
        self.bill.write_bytes((header + current + older.format('summary')).encode())
        exact = self.run_experiment(prefiltered=False)
        self.assertEqual(exact['verdict'], 'FALSIFIED')
        self.assertEqual(exact['observed_result']['unexplained_tokens'], 3)
        for row_type in ('request', ''):
            with self.subTest(row_type=row_type):
                self.bill.write_bytes((header + current + '\r\n' + older.format(row_type)).encode())
                result = self.run_experiment(prefiltered=False)
                self.assert_not_comparable(result)
                self.assertEqual(result['observed_result']['reason'], 'invalid_bill_granularity')
                self.assertEqual(result['observed_result']['unmatched'][0]['rows'], [{'row': 2}])

    def test_empty_period_keeps_out_of_period_station_layout(self):
        self.record((2, 3, 5))
        for row_type, mapping in (('request', 'provider_id_count'), ('summary', 'none')):
            with self.subTest(row_type=row_type):
                self.write_json(self.bill_row(5, date='2026-12-01', site='alpha', row_type=row_type))
                result = self.run_experiment(prefiltered=False)
                self.assert_not_comparable(result)
                self.assertEqual(result['observed_result']['reason'], 'no_bill_rows_in_scope')
                self.assertEqual(result['conditions']['bill_granularity'], row_type)
                self.assertEqual(result['conditions']['request_mapping'], mapping)

    def test_control_characters_cannot_disguise_columns_or_values(self):
        self.record((2, 3, 5))
        for field, value in (('site\x00', 'beta'), ('\ufeffsite', 'beta'), ('row\u200b_type', 'subtotal'),
                             ('total_tokens\x1f', 5), ('total_tokens', '8\x1f'), ('date', self.day + '\x1c'),
                             ('request_id', '\x1f'), ('input_tokens', '\x1f')):
            with self.subTest(field=field, value=value):
                self.write_json(self.bill_row(8) | {field: value})
                self.assert_not_comparable(self.run_experiment())
        self.bill = self.root / 'columns.csv'
        self.bill.write_text(f'date,model,total_tokens,site\0\n{self.day},m,8,beta\n', encoding='utf-8')
        self.assert_not_comparable(self.run_experiment())

    def test_csv_empty_fields_are_evidence_but_blank_lines_are_not(self):
        self.record((2, 3, 5))
        self.bill = self.root / 'empty.csv'
        content = f'date,model,total_tokens,site\n\n{self.day},m,8,alpha\n\n'
        self.bill.write_text(content, encoding='utf-8')
        self.assertEqual(self.run_experiment()['verdict'], 'FALSIFIED')
        for extra in (',,,', '"", , ,', '""'):
            with self.subTest(extra=extra):
                self.bill.write_text(content + extra + '\n', encoding='utf-8')
                result = self.run_experiment()
                self.assert_not_comparable(result)
                self.assertEqual(result['observed_result']['reason'], 'invalid_row_site')

    def test_request_id_cannot_turn_a_declared_summary_into_full_coverage(self):
        self.record((2, 3, 5))
        self.record((1, 1, 2))
        self.write_json(self.bill_row(5, row_type='summary', request_id='only-one'))
        self.assert_not_comparable(self.run_experiment())

    def test_whitespace_request_id_cannot_be_treated_as_an_empty_cell(self):
        self.record((2, 3, 5))
        self.write_json(self.bill_row(8, row_type='summary', request_id='  '))
        result = self.run_experiment()
        self.assert_not_comparable(result)
        self.assertEqual(result['observed_result']['unmatched'][0]['reason'], 'invalid_request_id')
        self.write_json(self.bill_row(8, row_type='summary', request_id=''))
        self.assertEqual(self.run_experiment()['verdict'], 'FALSIFIED')

    def test_malformed_timestamps_cannot_select_or_exclude_rows(self):
        self.record((2, 3, 5))
        for stamp in ('2026-12-02X12:00:00Z', '2026-12-02T23:30:00+00:99',
                      '2026-12-02T00:00:00+00:00:30', '2026-W49-3T12:00:00Z',
                      '0001-01-01T00:00:00+00:01', '9999-12-31T23:59:59-00:01'):
            with self.subTest(stamp=stamp):
                self.write_json([self.bill_row(8), self.bill_row(1, date=stamp)])
                result = self.run_experiment()
                self.assert_not_comparable(result)
                self.assertIn('invalid_date', {row['reason'] for row in result['observed_result']['unmatched']})

    def test_adversarial_local_text_is_not_echoed(self):
        model, request, outcome = ('MODEL_PRIVATE_TEXT', 'REQUEST_PRIVATE_TEXT', 'OUTCOME_PRIVATE_TEXT')
        self.record((2, 3, 5), model=model)
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute('UPDATE usage SET result=?', (outcome,))
            db.execute('UPDATE requests SET request_id=?, result=?', (request, outcome))
        self.write_json(self.bill_row(8, model, relay_request_id=request, extra='BILL_PRIVATE_TEXT'))
        result = self.run_experiment(match_by='request')
        self.assertEqual(result['verdict'], 'FALSIFIED')
        self.assertEqual(result['observed_result']['comparisons'][0]['model'], label_hash(model))
        self.assertEqual(result['observed_result']['comparisons'][0]['request_id'], label_hash(request))
        for private in (model, request, outcome, 'BILL_PRIVATE_TEXT', str(self.root)):
            self.assertNotIn(private, json.dumps(result))

    def test_invalid_outcome_types_cannot_support_a_comparison(self):
        self.record((2, 3, 5))
        self.write_json(self.bill_row(8))
        for status, outcome in (('PRIVATE_STATUS', 'ok'), (200, b'PRIVATE_RESULT'), (200, '')):
            with self.subTest(status=status, outcome=outcome):
                with closing(sqlite3.connect(self.path)) as db, db:
                    db.execute('UPDATE usage SET status=?, result=?', (status, outcome))
                    db.execute('UPDATE requests SET status=?, result=?', (status, outcome))
                result = self.run_experiment()
                self.assert_not_comparable(result)
                self.assertEqual(result['observed_result']['unmatched'][0]['reason'], 'invalid_ledger_outcome')
                self.assertNotIn('PRIVATE_', json.dumps(result, allow_nan=False))

    def test_partial_zero_delta_is_not_a_conclusion_about_all_rows(self):
        self.record((2, 3, 5))
        self.write_json([self.bill_row(5), self.bill_row(8, 'other')])
        result = self.run_experiment()
        self.assertEqual(result['verdict'], 'INCONCLUSIVE')
        observed = result['observed_result']
        self.assertEqual(observed['unexplained_tokens'], 0)
        self.assertIn('未匹配', observed['conclusion'])
        self.assertIn('不判断', ''.join(result['limitations']))

    def test_forged_not_sent_ack_does_not_hide_missing_usage(self):
        self.record((2, 3, 5))
        hidden = self.record((1, 1, 2))
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute('DELETE FROM usage WHERE total_tokens=2')
            db.execute("UPDATE requests SET result='not_sent' WHERE request_id=?", (hidden,))
        self.write_json(self.bill_row(5))
        result = self.run_experiment()
        self.assert_not_comparable(result)
        self.assertEqual(result['observed_result']['inconsistent_ledger_requests'], [label_hash(hidden)])

    def test_valid_not_sent_ack_does_not_add_a_usage_row(self):
        self.record((2, 3, 5))
        with patch('relay_manager.ledger.datetime', wraps=datetime) as clock:
            clock.now.return_value = datetime.fromisoformat(f'{self.day}T13:30:00+00:00')
            request = self.ledger.begin_request('sample', None, 'c' * 64, 'alpha', 'm')['request_id']
            self.ledger.mark_not_sent(request)
        self.write_json(self.bill_row(5))
        result = self.run_experiment()
        self.assertEqual(result['verdict'], 'NOT_FALSIFIED')
        self.assertEqual(result['observed_result']['local_usage']['by_date'][0]['requests'], 1)

    def test_malformed_local_date_blocks_its_own_model_only(self):
        self.record((2, 3, 5))
        self.record((1, 1, 2), model='n')
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute('INSERT INTO usage VALUES (?,?,?,?,?,?,?,?)',
                       ('PRIVATE_MALFORMED_STAMP', 'alpha', 'm', 200, 'ok', 1, 2, 3))
        self.write_json([self.bill_row(8), self.bill_row(3, 'n')])
        result = self.run_experiment()
        self.assertEqual(result['verdict'], 'INCONCLUSIVE')
        self.assertEqual([group['model'] for group in result['observed_result']['comparisons']], [label_hash('n')])
        usage = result['observed_result']['local_usage']
        self.assertEqual(len(usage['by_request']), 3)
        self.assertEqual([group['total_tokens'] for group in usage['by_model']], [5, 2])
        self.assertEqual([group['total_tokens'] for group in usage['by_date']], [7])
        self.assertNotIn('PRIVATE_MALFORMED_STAMP', json.dumps(result))

    def test_large_and_nonstandard_json_numbers_are_not_comparable(self):
        self.record((2, 3, 5))
        for token in ('9' * 4300, '"' + '9' * 4300 + '"', '9' * 4301, 'NaN', 'Infinity'):
            with self.subTest(kind=token[:4], size=len(token)):
                self.bill.write_text(f'{{"date":"{self.day}","model":"m",'
                                     f'"input_tokens":{token},"output_tokens":9}}', encoding='utf-8')
                self.assert_not_comparable(self.run_experiment())
        self.write_json(self.bill_row(10**38 - 1))
        self.assertEqual(self.run_experiment()['observed_result']['unexplained_tokens'], 10**38 - 6)

    def test_oversized_json_integers_are_not_interpreted_as_labels_or_unrelated_counts(self):
        self.record((2, 3, 5))
        self.record((1, 1, 2), model='n')
        huge = '9' * 5000
        for field, reason in (('total_tokens', 'invalid_token_count'), ('request_id', 'invalid_request_id')):
            with self.subTest(field=field):
                rows = [self.bill_row(5) | {field: 'placeholder'}, self.bill_row(3, 'n', note='placeholder')]
                self.bill.write_text(json.dumps(rows).replace('"placeholder"', huge), encoding='utf-8')
                result = self.run_experiment()
                self.assertEqual(result['verdict'], 'INCONCLUSIVE')
                observed = result['observed_result']
                self.assertEqual(observed['unmatched'][0]['bill_rows'], [{'row': 1, 'problem': reason}])
                self.assertEqual(observed['unexplained_tokens'], 1)
                self.assertNotIn(huge, json.dumps(result, allow_nan=False))

    def test_csv_field_limit_is_part_of_the_import_conditions(self):
        self.record((2, 3, 5))
        self.bill = self.root / 'export.csv'
        self.bill.write_text(f'date,model,total_tokens,note\n{self.day},m,8,{"z" * 40}\n', encoding='utf-8')
        previous = csv.field_size_limit(40)
        self.addCleanup(csv.field_size_limit, previous)
        accepted = self.run_experiment()
        self.assertEqual(accepted['verdict'], 'FALSIFIED')
        csv.field_size_limit(39)
        rejected = self.run_experiment()
        self.assert_not_comparable(rejected)
        self.assertEqual(rejected['conditions']['csv_field_limit'], 39)
        self.assertEqual(rejected['observed_result']['reason'], 'csv_field_too_large')
        self.assertEqual(rejected['observed_result']['unmatched'][0]['rows'], [{'row': 1}])
        self.assertNotEqual(rejected['request_hash'], accepted['request_hash'])
        self.assertEqual(rejected['response_hash'], accepted['response_hash'])
        self.assertEqual(csv.field_size_limit(), 39)

    def test_non_regular_or_oversized_bill_is_not_read(self):
        self.record((2, 3, 5))
        self.bill.mkdir()
        self.assertEqual(self.run_experiment()['verdict'], 'NOT_RUN')
        self.bill.rmdir()
        with self.bill.open('wb') as handle:
            handle.truncate(16 * 1024 * 1024 + 1)
        result = self.run_experiment()
        self.assert_not_comparable(result)
        self.assertEqual(result['observed_result']['reason'], 'bill_too_large')
        self.assertIsNone(result['response_hash'])

    def test_row_limit_rejects_instead_of_truncating(self):
        self.record((2, 3, 5))
        inputs = {'json': b'[' + b'null,' * 50_000 + b'null]',
                  'csv': b'date,model,total_tokens\n' + b'2026-12-02,m,5\n' * 50_001}
        for suffix, content in inputs.items():
            with self.subTest(suffix=suffix):
                self.bill = self.root / f'bill.{suffix}'
                self.bill.write_bytes(content)
                result = self.run_experiment()
                self.assert_not_comparable(result)
                self.assertEqual(result['observed_result']['reason'], 'too_many_bill_rows')
                self.assertEqual(result['response_hash'], hashlib.sha256(content).hexdigest())

    def test_json_structure_limits_precede_materialization(self):
        self.record((2, 3, 5))
        for content in (b'{"rows":[' + b'{},' * 50_000 + b'{}]}',
                        b'[' * 65 + b']' * 65,
                        b'{' + b','.join(f'"k{number}":0'.encode() for number in range(1025)) + b'}'):
            with self.subTest(size=len(content)):
                self.bill.write_bytes(content)
                with patch('relay_manager.reconcile.json.loads') as decode:
                    result = self.run_experiment()
                    decode.assert_not_called()
                self.assert_not_comparable(result)
                self.assertEqual(result['response_hash'], hashlib.sha256(content).hexdigest())

    def test_json_structure_limits_ignore_quoted_delimiters(self):
        self.record((2, 3, 5))
        note = '\\"' + '[{' * 100 + ',' * 50_001 + '"\\'
        self.write_json({'rows': [self.bill_row(5, note=note)]})
        self.assertEqual(self.run_experiment()['verdict'], 'NOT_FALSIFIED')

    def test_json_structure_budget_is_inclusive_across_containers(self):
        self.record((2, 3, 5))
        self.write_json([self.bill_row(5)])
        with patch('relay_manager.reconcile.MAX_JSON_STRUCTURE', 4):
            self.assertEqual(self.run_experiment()['verdict'], 'NOT_FALSIFIED')
            self.write_json([self.bill_row(5, extra=[])])
            result = self.run_experiment()
            self.assert_not_comparable(result)
            self.assertEqual(result['observed_result']['reason'], 'bill_too_complex')

    def test_csv_column_limit_does_not_drop_excess_fields(self):
        self.record((2, 3, 5))
        self.bill = self.root / 'oversize.csv'
        columns = ','.join(f'ignored_{number}' for number in range(1022))
        self.bill.write_text(f'date,model,total_tokens,{columns}\n{self.day},m,8\n', encoding='utf-8')
        self.assert_not_comparable(self.run_experiment())

    def test_wide_csv_keeps_scope_and_mapping_in_short_rows(self):
        request = self.record((2, 3, 5))
        self.bill = self.root / 'wide.csv'
        unused = ','.join(f'ignored_{number}' for number in range(500))
        self.bill.write_text(f'date,model,total_tokens,request_id,{unused},relay_request_id,site\n'
                             f'{self.day},m,8,{request}\n', encoding='utf-8')
        result = self.run_experiment(match_by='request')
        self.assert_not_comparable(result)
        self.assertEqual(result['observed_result']['reason'], 'invalid_row_site')

    def test_csv_width_must_match_even_when_totals_are_present(self):
        self.record((2, 3, 5))
        self.bill = self.root / 'export.csv'
        header = 'date,model,total_tokens,site,output_tokens\n'
        for tail in ('', ',3,extra'):
            with self.subTest(tail=tail):
                self.bill.write_text(header + f'\n{self.day},m,8,alpha{tail}\n', encoding='utf-8')
                result = self.run_experiment(prefiltered=False)
                self.assert_not_comparable(result)
                observed = result['observed_result']
                self.assertEqual(observed['reason'], 'invalid_csv_width')
                self.assertEqual(observed['unmatched'][0]['rows'], [{'row': 1}])
        self.bill.write_text(header + f'{self.day},m,8,alpha,\n', encoding='utf-8')
        self.assertEqual(self.run_experiment(prefiltered=False)['verdict'], 'FALSIFIED')

    def test_csv_column_limit_precedes_row_allocation(self):
        self.bill = self.root / 'columns.csv'
        self.bill.write_text('date,model,total_tokens\n' + ',' * 1024, encoding='utf-8')
        with patch('relay_manager.reconcile.csv.reader') as reader:
            result = self.run_experiment()
            reader.assert_not_called()
        self.assert_not_comparable(result)
        self.assertEqual(result['observed_result']['reason'], 'too_many_bill_columns')

    def test_csv_row_limit_counts_records_before_decoding(self):
        self.record((2, 3, 5))
        self.bill = self.root / 'rows.csv'
        header = '\r\ndate,model,total_tokens,site,note\r\n\r\n'
        first = f'{self.day},m,5,alpha,"first\r\nline"\r\n'
        second = f'{self.day},m,5,beta,note'
        with patch('relay_manager.reconcile.MAX_BILL_ROWS', 2):
            self.bill.write_bytes((header + first + second).encode())
            self.assertEqual(self.run_experiment(prefiltered=False)['verdict'], 'NOT_FALSIFIED')
            for ending in ('', '\n', '\r', '\r\n'):
                with self.subTest(ending=ending):
                    self.bill.write_bytes((header + first + second + '\n\n' + second + ending).encode())
                    with patch('relay_manager.reconcile.csv.reader') as reader:
                        result = self.run_experiment(prefiltered=False)
                        reader.assert_not_called()
                    self.assert_not_comparable(result)
                    observed = result['observed_result']
                    self.assertEqual(observed['reason'], 'too_many_bill_rows')
                    self.assertEqual(observed['unmatched'][0]['rows'], [{'row': 3}])

    def test_csv_quoted_fields_can_span_lines_but_bare_quotes_are_invalid(self):
        self.record((2, 3, 5))
        self.bill = self.root / 'quoted.csv'
        header = 'date,model,total_tokens,note\r\n'
        note = '"first ""line""\r\n' + ',' * 1024 + '"'
        self.bill.write_bytes((header + f'{self.day},m,5,{note}\r\n').encode())
        self.assertEqual(self.run_experiment()['verdict'], 'NOT_FALSIFIED')
        self.bill.write_text(f'date,model,total_tokens,si"te\n{self.day},m,8,beta\n', encoding='utf-8')
        result = self.run_experiment()
        self.assert_not_comparable(result)
        self.assertEqual(result['observed_result']['reason'], 'invalid_csv_quoting')

    def test_csv_errors_locate_logical_rows_not_physical_lines(self):
        self.record((2, 3, 5))
        self.bill = self.root / 'export.csv'
        header = '\r\n\r\ndate,model,total_tokens,note\r\n'
        prefix = header + f'{self.day},m,5,"first\r\n""line"""\r\n\r\n'
        for tail, reason in (('"PRIVATE_TEXT', 'invalid_csv_quoting'),
                             ('"PRIVATE_TEXT"junk', 'invalid_csv_quoting'),
                             ('PRIVATE"TEXT', 'invalid_csv_quoting'),
                             (',' * 1024, 'too_many_bill_columns')):
            with self.subTest(tail=tail[:20]):
                self.bill.write_bytes((prefix + f'{self.day},m,7,{tail}').encode())
                result = self.run_experiment()
                self.assert_not_comparable(result)
                observed = result['observed_result']
                self.assertEqual(observed['reason'], reason)
                self.assertEqual(observed['unmatched'], [{'side': 'bill', 'reason': reason, 'rows': [{'row': 2}]}])
                self.assertNotIn('PRIVATE', json.dumps(result))
        self.bill.write_bytes(b'\r\n"date"junk,model,total_tokens\r\n')
        result = self.run_experiment()
        self.assert_not_comparable(result)
        self.assertEqual(result['observed_result']['reason'], 'invalid_csv_quoting')
        self.assertEqual(result['observed_result']['unmatched'], [])

    def test_csv_limit_counts_decoded_characters_including_at_eof(self):
        self.record((2, 3, 5))
        self.bill = self.root / 'quoted.csv'
        previous = csv.field_size_limit(16)
        self.addCleanup(csv.field_size_limit, previous)
        prefix = f'date,model,total_tokens,note\n{self.day},m,5,'
        note = '账单' * 5 + '\r\n' + '"' * 4
        for ending in ('', '\n', '\r', '\r\n'):
            with self.subTest(ending=ending):
                for extra in ('', '字'):
                    field = '"' + note.replace('"', '""') + extra + '"'
                    self.bill.write_bytes((prefix + field + ending).encode())
                    result = self.run_experiment()
                    if extra:
                        self.assert_not_comparable(result)
                        self.assertEqual(result['observed_result']['reason'], 'csv_field_too_large')
                    else:
                        self.assertEqual(result['verdict'], 'NOT_FALSIFIED')

    def test_json_syntax_errors_are_distinct_from_an_unusable_layout(self):
        self.record((2, 3, 5))
        for content, reason in ((b'{"PRIVATE_TEXT":}', 'invalid_json_syntax'),
                                (b'{"PRIVATE_TEXT":1},{}', 'invalid_json_syntax'),
                                (b'[NaN]', 'invalid_json_constant'),
                                (b'{"rows":false}', 'unreadable_bill_format')):
            with self.subTest(content=content):
                self.bill.write_bytes(content)
                result = self.run_experiment()
                self.assert_not_comparable(result)
                self.assertEqual(result['observed_result']['reason'], reason)
                self.assertNotIn('PRIVATE_TEXT', json.dumps(result))
                self.assertEqual(result['response_hash'], hashlib.sha256(content).hexdigest())

    def test_import_errors_identify_the_problem_without_echoing_values(self):
        self.record((2, 3, 5))
        for suffix, content, reason in (
            ('txt', b'PRIVATE_TEXT', 'unsupported_bill_format'),
            ('csv', b'PRIVATE_TEXT\xff', 'invalid_bill_encoding'),
            ('csv', b'date,PRIVATE_TEXT,private-text\n', 'duplicate_column'),
            ('json', b'{"PRIVATE_TEXT":1,"private text":2}', 'duplicate_column'),
            ('json', b'{"PRIVATE_TEXT":1,"  ":0}', 'invalid_column'),
        ):
            with self.subTest(suffix=suffix, reason=reason):
                self.bill = self.root / f'bill.{suffix}'
                self.bill.write_bytes(content)
                result = self.run_experiment()
                self.assert_not_comparable(result)
                self.assertEqual(result['observed_result']['reason'], reason)
                self.assertEqual(result['response_hash'], hashlib.sha256(content).hexdigest())
                self.assertNotIn('PRIVATE_TEXT', json.dumps(result))

    def test_invisible_format_characters_cannot_hide_scope(self):
        self.record((2, 3, 5))
        for separator in ('\u00ad', '\u061c', '\u180e', '\U000e0001', '\u034f', '\ufe0f', '\U000e0100'):
            with self.subTest(separator=ascii(separator)):
                self.write_json(self.bill_row(8) | {f'si{separator}te': 'beta'})
                result = self.run_experiment()
                self.assert_not_comparable(result)
                self.assertEqual(result['observed_result']['reason'], 'invalid_column')

    def test_invisible_suffix_is_not_a_distinct_provider_request(self):
        self.record((2, 3, 5))
        self.record((1, 1, 2))
        self.write_json([self.bill_row(5, row_type='request', request_id='PRIVATE_ID'),
                         self.bill_row(2, row_type='request', request_id='PRIVATE_ID\ufe0f')])
        result = self.run_experiment()
        self.assert_not_comparable(result)
        self.assertEqual(result['observed_result']['unmatched'][0]['reason'], 'invalid_request_id')
        self.assertNotIn('PRIVATE_ID', json.dumps(result))

    def test_empty_bill_scope_retains_unmatched_local_rows(self):
        self.record((2, 3, 5))
        for rows in ([], [self.bill_row(8, site='beta')], [self.bill_row(8, date='2026-12-01')]):
            with self.subTest(rows=rows):
                self.write_json(rows)
                result = self.run_experiment()
                self.assert_not_comparable(result)
                observed = result['observed_result']
                self.assertEqual(observed['reason'], 'no_bill_rows_in_scope')
                self.assertEqual(observed['unmatched'][0]['reason'], 'missing_bill')

    def test_changed_bill_does_not_supply_a_snapshot_or_a_delta(self):
        self.record((2, 3, 5))
        self.write_json(self.bill_row(8))
        original = os.fstat

        def changed_size(descriptor):
            info = original(descriptor)
            return MagicMock(st_mode=info.st_mode, st_dev=info.st_dev, st_ino=info.st_ino,
                             st_size=info.st_size + 1, st_mtime_ns=info.st_mtime_ns, st_ctime_ns=info.st_ctime_ns)

        with patch('relay_manager.reconcile.os.fstat', side_effect=changed_size):
            result = self.run_experiment()
        self.assert_not_comparable(result)
        self.assertIsNone(result['response_hash'])
        self.assertEqual(result['observed_result']['reason'], 'bill_changed_during_read')

    def test_bill_metadata_change_is_not_hidden_by_unchanged_size_and_mtime(self):
        self.record((2, 3, 5))
        self.write_json(self.bill_row(8))
        info = self.bill.stat()
        changed = MagicMock(st_mode=info.st_mode, st_dev=info.st_dev, st_ino=info.st_ino,
                            st_size=info.st_size, st_mtime_ns=info.st_mtime_ns, st_ctime_ns=info.st_ctime_ns + 1)
        with patch('relay_manager.reconcile.os.fstat', side_effect=(info, changed)):
            result = self.run_experiment()
        self.assert_not_comparable(result)
        self.assertIsNone(result['response_hash'])
        self.assertEqual(result['observed_result']['reason'], 'bill_changed_during_read')

    def test_bill_replacement_during_read_is_not_a_stable_snapshot(self):
        self.record((2, 3, 5))
        self.write_json(self.bill_row(5))
        other = self.root / 'replacement.json'
        other.write_text(json.dumps(self.bill_row(8)), encoding='utf-8')
        original = Path.stat
        snapshots = iter((original(self.bill), original(other)))

        def stat_at_path(path, **options):
            if path == self.bill:
                return next(snapshots)
            return original(path, **options)

        with patch.object(Path, 'stat', stat_at_path):
            result = self.run_experiment()
        self.assert_not_comparable(result)
        self.assertIsNone(result['response_hash'])
        self.assertEqual(result['observed_result']['reason'], 'bill_changed_during_read')

    def test_bill_descriptor_must_match_the_path_snapshot(self):
        self.record((2, 3, 5))
        self.write_json(self.bill_row(5))
        other = self.root / 'transient.json'
        other.write_text(json.dumps(self.bill_row(8)), encoding='utf-8')
        info = self.bill.stat()
        os.utime(other, ns=(info.st_atime_ns, info.st_mtime_ns))
        os.utime(self.bill, ns=(info.st_atime_ns, info.st_mtime_ns))
        self.assertEqual(self.bill.stat().st_mtime_ns, other.stat().st_mtime_ns)
        self.assertEqual(self.bill.stat().st_size, other.stat().st_size)
        open_file = os.open

        def open_transient(path, flags):
            return open_file(other if path == self.bill else path, flags)

        with patch('relay_manager.reconcile.os.open', side_effect=open_transient):
            result = self.run_experiment()
        self.assert_not_comparable(result)
        self.assertIsNone(result['response_hash'])
        self.assertEqual(result['observed_result']['reason'], 'bill_changed_during_read')
        self.assertEqual(self.run_experiment()['verdict'], 'NOT_FALSIFIED')

    def test_read_and_decode_failures_do_not_publish_exception_text(self):
        self.record((2, 3, 5))
        self.bill = self.root / 'export.csv'
        self.bill.write_bytes(b'date,model,total_tokens\n2026-12-02,m,5\n')
        digest = hashlib.sha256(self.bill.read_bytes()).hexdigest()
        for target, error, verdict, reason, response_hash in (
            ('os.fstat', OSError('PRIVATE_PATH'), 'NOT_RUN', 'bill_unavailable', None),
            ('csv.reader', csv.Error('PRIVATE_TEXT'), 'INCONCLUSIVE', 'unreadable_bill_format', digest),
        ):
            with self.subTest(target=target), patch('relay_manager.reconcile.' + target, side_effect=error):
                result = self.run_experiment()
                self.assertEqual(result['verdict'], verdict)
                self.assertEqual(result['observed_result']['reason'], reason)
                self.assertIsNone(result['observed_result']['unexplained_tokens'])
                if verdict == 'NOT_RUN':
                    self.assert_unexecuted_local_snapshot(result)
                else:
                    self.assertRegex(result['request_hash'], r'^[0-9a-f]{64}$')
                self.assertEqual(result['response_hash'], response_hash)
                self.assertNotIn('PRIVATE_', json.dumps(result))

    def test_request_state_must_agree_with_recorded_result(self):
        request = self.record((2, 3, 5))
        self.write_json(self.bill_row(8))
        for state, outcome in (('unknown', 'ok'), ('completed', 'UNKNOWN'), ('completed', 'client_gone')):
            with self.subTest(state=state, outcome=outcome):
                with closing(sqlite3.connect(self.path)) as db, db:
                    db.execute('UPDATE usage SET result=?', (outcome,))
                    db.execute('UPDATE requests SET state=?, result=?', (state, outcome))
                result = self.run_experiment()
                self.assert_not_comparable(result)
                self.assertEqual(result['observed_result']['inconsistent_ledger_requests'], [label_hash(request)])
                self.assertNotIn(request, json.dumps(result))
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("UPDATE requests SET state='unknown'")
        self.assertEqual(self.run_experiment()['verdict'], 'FALSIFIED')

    def test_invalid_reservation_state_cannot_use_an_out_of_scope_timestamp(self):
        self.record((2, 3, 5))
        self.write_json(self.bill_row(8))
        with patch('relay_manager.ledger.datetime', wraps=datetime) as clock:
            clock.now.return_value = datetime.fromisoformat('2026-12-01T23:59:59Z')
            request = self.ledger.begin_request('sample', 'pending', 'a' * 64, 'alpha', 'm')['request_id']
            clock.now.return_value = datetime.fromisoformat('2026-12-03T00:00:00Z')
            self.ledger.record('alpha', 'm', 200, 'ok', (2, 3, 5), request_id=request)
        self.assertEqual(self.run_experiment()['verdict'], 'FALSIFIED')
        for recorded in (0, 1):
            with self.subTest(recorded=recorded):
                with closing(sqlite3.connect(self.path)) as db, db:
                    db.execute("UPDATE requests SET state='unknown', recorded=? WHERE request_id=?",
                               (recorded, request))
                result = self.run_experiment()
                self.assert_not_comparable(result)
                self.assertEqual(result['observed_result']['inconsistent_ledger_requests'], [label_hash(request)])
                self.assertEqual(result['observed_result']['pending'], [])

    def test_invalid_terminal_outcome_cannot_use_an_out_of_scope_timestamp(self):
        self.record((2, 3, 5))
        outside = self.record((1, 1, 2), stamp='2026-12-03T12:00:00Z')
        self.write_json(self.bill_row(8))
        self.assertEqual(self.run_experiment()['verdict'], 'FALSIFIED')
        for recorded in (0, 1):
            for status, outcome, model in ((500, 'ok', 'm'), (0, 'connect_failed', 'm'),
                                           (200, 'ok', b'PRIVATE_MODEL'), (200, b'PRIVATE_RESULT', 'm')):
                with self.subTest(recorded=recorded, status=status, outcome=outcome, model=model):
                    with closing(sqlite3.connect(self.path)) as db, db:
                        db.execute('UPDATE requests SET recorded=?, status=?, result=?, model=? WHERE request_id=?',
                                   (recorded, status, outcome, model, outside))
                    result = self.run_experiment()
                    self.assert_not_comparable(result)
                    self.assertEqual(result['observed_result']['inconsistent_ledger_requests'], [label_hash(outside)])
                    self.assertEqual(result['observed_result']['pending'], [])
                    self.assertNotIn('PRIVATE_', json.dumps(result, allow_nan=False))

    def test_malformed_terminal_request_id_cannot_pass_the_date_filter(self):
        self.record((2, 3, 5))
        outside = self.record((1, 1, 2), stamp='2026-12-03T12:00:00Z')
        self.write_json(self.bill_row(8))
        self.assertEqual(self.run_experiment()['verdict'], 'FALSIFIED')
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute('UPDATE requests SET request_id=? WHERE request_id=?', (b'PRIVATE_ID', outside))
        result = self.run_experiment()
        self.assert_not_comparable(result)
        self.assertEqual(result['observed_result']['inconsistent_ledger_requests'], [None])
        self.assertNotIn('PRIVATE_', json.dumps(result, allow_nan=False))

    def test_malformed_pending_counts_cannot_be_excluded_as_future_evidence(self):
        self.record((2, 3, 5))
        self.write_json(self.bill_row(8))
        with patch('relay_manager.ledger.datetime', wraps=datetime) as clock:
            clock.now.return_value = datetime.fromisoformat('2026-12-03T00:00:00Z')
            request = self.ledger.begin_request('sample', 'pending', 'a' * 64, 'alpha', 'm')['request_id']
        self.assertEqual(self.run_experiment()['verdict'], 'FALSIFIED')
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute('UPDATE requests SET total_tokens=5 WHERE request_id=?', (request,))
        result = self.run_experiment()
        self.assert_not_comparable(result)
        self.assertEqual(result['observed_result']['pending'], [
            {'request_id': label_hash(request), 'date': None, 'state': 'pending'},
        ])

    def test_invalid_paths_and_corrupt_ledger_are_not_run(self):
        self.write_json(self.bill_row(5))
        self.path.write_bytes(b'not a database')
        result = self.run_experiment()
        self.assertEqual(result['verdict'], 'NOT_RUN')
        self.assertEqual(result['observed_result']['reason'], 'ledger_unavailable')
        self.path = None
        self.assertEqual(self.run_experiment()['verdict'], 'NOT_RUN')
        self.path = self.root / 'new.sqlite3'
        self.ledger = Ledger(self.path)
        for path in (None, 'bad\0bill.json'):
            with self.subTest(path=path):
                self.bill = path
                result = self.run_experiment()
                self.assertEqual(result['verdict'], 'NOT_RUN')
                self.assertEqual(result['observed_result']['reason'], 'bill_unavailable')

    def test_path_resolution_errors_do_not_leak_details(self):
        self.bill = MagicMock(spec=os.PathLike)
        for error in (OSError, RuntimeError):
            with self.subTest(error=error):
                self.bill.__fspath__.side_effect = error('PRIVATE_PATH')
                result = self.run_experiment()
                self.assertEqual(result['verdict'], 'NOT_RUN')
                self.assertEqual(result['observed_result']['reason'], 'bill_unavailable')
                self.assertNotIn('PRIVATE_PATH', json.dumps(result))

    def test_broken_grouping_with_deep_or_duplicate_json_and_ragged_csv(self):
        self.record((2, 3, 5))
        for content in (b'[' * 2000 + b']' * 2000,
                        b'{"date":"2026-12-02","model":"m","Total Tokens":8,"total-tokens":5}'):
            self.bill.write_bytes(content)
            self.assert_not_comparable(self.run_experiment())
        self.bill = self.root / 'ragged.csv'
        self.bill.write_text(f'date,model,total_tokens\n{self.day},m,8\n{self.day},m,1,extra\n',
                             encoding='utf-8')
        self.assert_not_comparable(self.run_experiment())

    def test_all_verdicts_use_the_same_fixed_record_contract(self):
        self.record((2, 3, 5))
        fields = {'claim', 'experiment_id', 'protocol', 'conditions', 'request_hash', 'response_hash',
                  'observed_result', 'verdict', 'limitations', 'timestamp', 'rule_version'}
        for content, expected in ((None, 'NOT_RUN'), (b'\xff', 'INCONCLUSIVE'),
                                  (b'{"date":"2026-12-02","model":"m","total_tokens":5}', 'NOT_FALSIFIED'),
                                  (b'{"date":"2026-12-02","model":"m","total_tokens":8}', 'FALSIFIED')):
            with self.subTest(verdict=expected):
                if content is not None:
                    self.bill.write_bytes(content)
                result = self.run_experiment()
                self.assertEqual(set(result), fields)
                self.assertEqual(result['verdict'], expected)
                if expected == 'NOT_RUN':
                    self.assert_unexecuted_local_snapshot(result)
                else:
                    self.assertIsNotNone(result['request_hash'])
                digest = None if content is None else hashlib.sha256(content).hexdigest()
                self.assertEqual(result['response_hash'], digest)
                json.dumps(result, allow_nan=False)
