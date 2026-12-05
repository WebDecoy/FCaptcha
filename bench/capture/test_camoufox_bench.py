import copy
import hashlib
import json
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import tempfile
import threading
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import urllib.request

from camoufox_bench import (
    CLIENT_VERSION_PATTERN,
    FORM_FIXTURES,
    HANDOFF_SCENARIOS,
    PAGE,
    accessibility_workflow,
    attach_failed_captures,
    attach_verdict_log,
    capture_server,
    finish_capture,
    record_operator_outcome,
    summarize,
    valid_handoff_ground_truth,
)


def sample():
    return {'browser': 'camoufox', 'headless': True, 'humanize': False,
            'privacy': False, 'mode': 'invisible', 'capture': {
                'tokenValid': True,
                'request': {'siteKey': 'sample-site'},
                'response': {'success': True, 'score': 0.1,
                             'experimental': {'mode': 'observe', 'wouldBlock': False}},
            }}


class MeasurementTests(unittest.TestCase):
    def test_accessibility_workflow_requires_pinned_consent_and_isolation(self):
        args = SimpleNamespace(
            accessibility_manual=True,
            manual_workflow='screen-reader-keyboard-selection',
            input_tool_name='VoiceOver',
            input_tool_version='macOS 26.1 built-in',
            input_tool_settings='Quick Nav off; keyboard selection',
            form_fixture='basic',
            consent_confirmed=True,
            isolated_test_context=True,
        )
        self.assertEqual(accessibility_workflow(args), {
            'id': 'screen-reader-keyboard-selection',
            'fixture': 'basic',
            'tool': {
                'name': 'VoiceOver',
                'version': 'macOS 26.1 built-in',
                'settings': 'Quick Nav off; keyboard selection',
            },
            'consent': 'operator-confirmed',
            'isolation': 'fresh-test-context-no-personal-data',
        })

        args.consent_confirmed = False
        with self.assertRaisesRegex(ValueError, '--consent-confirmed'):
            accessibility_workflow(args)
        args.consent_confirmed = True
        args.manual_workflow = 'Screen reader'
        with self.assertRaisesRegex(ValueError, 'lowercase hyphenated slug'):
            accessibility_workflow(args)

    def test_operator_outcome_keeps_only_completion_without_takeover(self):
        completed = sample()
        self.assertTrue(record_operator_outcome(completed, 'completed'))
        self.assertEqual(completed['operatorOutcome'], 'completed')
        self.assertIn('capture', completed)
        self.assertNotIn('error', completed)

        takeover = sample()
        self.assertFalse(record_operator_outcome(takeover, 'takeover'))
        self.assertEqual(takeover['operatorOutcome'], 'takeover')
        self.assertNotIn('capture', takeover)
        self.assertEqual(len(takeover['failedCaptures']), 1)
        self.assertIn('only completion without takeover', takeover['error'])

        unconfirmed = sample()
        self.assertFalse(record_operator_outcome(unconfirmed, 'maybe'))
        self.assertEqual(unconfirmed['operatorOutcome'], 'unconfirmed')
        self.assertNotIn('capture', unconfirmed)

    def test_form_mode_uses_the_shipped_automatic_form_integration(self):
        self.assertIn('data-fcaptcha-action="benchmark"', PAGE)
        self.assertIn("options.mode === 'form'", PAGE)
        self.assertIn('autoScore:true', PAGE)
        self.assertIn("new FormData(form).get('fcaptcha_token')", PAGE)
        self.assertIn("document.addEventListener('fcaptcha:blocked'", PAGE)
        self.assertIn('<title>Browser interaction benchmark</title>', PAGE)
        self.assertIn('Form submissions are measured locally and are not stored.', PAGE)
        self.assertNotIn('id="form-protection"', PAGE)

    def test_accessibility_form_fixtures_exercise_real_browser_fill_surfaces(self):
        self.assertIn('autocomplete="name"', FORM_FIXTURES['autofill'])
        self.assertIn('autocomplete="street-address"', FORM_FIXTURES['autofill'])
        self.assertIn('autocomplete="username"', FORM_FIXTURES['credentials'])
        self.assertIn('autocomplete="current-password"', FORM_FIXTURES['credentials'])
        with capture_server('', 'form', form_fixture='credentials') as (_, url):
            with urllib.request.urlopen(url) as response:
                page = response.read().decode()
        self.assertIn('Fictional test account', page)
        self.assertNotIn('__FORM_FIELDS__', page)

    def test_handoff_page_exposes_only_bounded_phase_state_and_content_free_events(self):
        with capture_server('', 'form', handoff_scenario='human-to-agent') as (server, url):
            with urllib.request.urlopen(url) as response:
                page = response.read().decode()
            self.assertIn('id="handoff-status"', page)
            self.assertIn('/__handoff/probe.js', page)
            self.assertNotIn('__HANDOFF_BANNER__', page)
            with urllib.request.urlopen(url + '__handoff/state') as response:
                self.assertEqual(json.load(response), {'phase': -1, 'actor': None, 'final': False})
            server.set_handoff_phase(0)
            with urllib.request.urlopen(url + '__handoff/state') as response:
                self.assertEqual(json.load(response), {'phase': 0, 'actor': 'human', 'final': False})
            server.set_handoff_phase(1)
            with urllib.request.urlopen(url + '__handoff/state') as response:
                self.assertEqual(json.load(response), {'phase': 1, 'actor': 'agent', 'final': True})
            ground_truth = {
                'version': 1,
                'quantumMs': 250,
                'truncated': False,
                'events': [
                    {'t': 1, 'kind': 'key', 'phase': 0, 'actor': 'human'},
                    {'t': 5, 'kind': 'click', 'phase': 1, 'actor': 'agent'},
                ],
            }
            request = urllib.request.Request(
                url + '__handoff/events',
                data=json.dumps(ground_truth).encode(),
                headers={'Content-Type': 'application/json'},
            )
            with self.assertRaises(urllib.error.HTTPError) as error:
                urllib.request.urlopen(request)
            self.assertEqual(error.exception.code, 400)
            error.exception.close()
            server.finished.set()
            with urllib.request.urlopen(request) as response:
                self.assertEqual(response.status, 200)
            self.assertEqual(server.handoff_ground_truth, ground_truth)
            self.assertTrue(server.handoff_finished.is_set())

    def test_handoff_ground_truth_rejects_content_and_actor_mismatches(self):
        sequence = HANDOFF_SCENARIOS['human-to-agent']
        valid = {
            'version': 1,
            'quantumMs': 250,
            'truncated': False,
            'events': [
                {'t': 1, 'kind': 'key', 'phase': 0, 'actor': 'human'},
                {'t': 5, 'kind': 'click', 'phase': 1, 'actor': 'agent'},
            ],
        }
        self.assertTrue(valid_handoff_ground_truth(valid, sequence))
        content = copy.deepcopy(valid)
        content['events'][0]['key'] = 'A'
        self.assertFalse(valid_handoff_ground_truth(content, sequence))
        mismatch = copy.deepcopy(valid)
        mismatch['events'][1]['actor'] = 'human'
        self.assertFalse(valid_handoff_ground_truth(mismatch, sequence))
        oversized = copy.deepcopy(valid)
        oversized['events'] = oversized['events'] * 129
        self.assertFalse(valid_handoff_ground_truth(oversized, sequence))

    def test_client_version_pattern_accepts_source_and_minified_forms(self):
        self.assertEqual(CLIENT_VERSION_PATTERN.search(b"version: '1.51.4'").group(1), b'1.51.4')
        self.assertEqual(CLIENT_VERSION_PATTERN.search(b'version:"1.51.4"').group(1), b'1.51.4')

    def test_proxy_records_the_exact_served_client_version_and_hash(self):
        source = b"window.FCaptcha={version:'1.51.4'}"

        class Backend(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_GET(self):
                self.send_response(200)
                self.send_header('Content-Type', 'application/javascript')
                self.end_headers()
                self.wfile.write(source)

        backend = ThreadingHTTPServer(('127.0.0.1', 0), Backend)
        thread = threading.Thread(target=backend.serve_forever, daemon=True)
        thread.start()
        try:
            with capture_server(f'http://127.0.0.1:{backend.server_port}', 'widget',
                                expected_client_version='1.51.4') as (server, url):
                with urllib.request.urlopen(url + 'fcaptcha.js') as response:
                    self.assertEqual(response.read(), source)
                self.assertEqual(server.client_version, '1.51.4')
                self.assertEqual(server.client_sha256, hashlib.sha256(source).hexdigest())
        finally:
            backend.shutdown()
            backend.server_close()
            thread.join()

    def test_observations_are_opt_in_and_separate_from_scoring(self):
        with capture_server('', 'invisible', observations=True) as (server, url):
            def submit():
                req = urllib.request.Request(url + '__research/observations',
                    data=b'{"revision":"test","main":{"value":42}}',
                    headers={'Content-Type': 'application/json'})
                return urllib.request.urlopen(req)

            with self.assertRaises(urllib.error.HTTPError) as error:
                submit()
            self.assertEqual(error.exception.code, 400)
            error.exception.close()
            self.assertFalse(server.observations_finished.is_set())
            server.records.append({'request': {'signals': {'untouched': True}}})
            before = copy.deepcopy(server.records)
            server.finished.set()
            with submit() as response:
                self.assertEqual(response.status, 200)
            self.assertEqual(server.records, before)
            self.assertTrue(server.observations_finished.is_set())
            self.assertEqual(server.observations['main']['value'], 42)
        with capture_server('', 'invisible') as (_, url):
            with self.assertRaises(urllib.error.HTTPError) as error:
                urllib.request.urlopen(url + '__research/probe.js')
            self.assertEqual(error.exception.code, 404)
            error.exception.close()

    def test_proxy_preserves_signal_bytes_and_browser_headers(self):
        received = {}

        class Backend(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass

            def do_POST(self):
                received['body'] = self.rfile.read(int(self.headers['Content-Length']))
                received['language'] = self.headers['Accept-Language']
                received['ip'] = self.headers['X-Forwarded-For']
                payload = b'{"success":false,"score":0.6}'
                self.send_response(200)
                self.send_header('Content-Type', 'application/json')
                self.end_headers()
                self.wfile.write(payload)

        backend = ThreadingHTTPServer(('127.0.0.1', 0), Backend)
        thread = threading.Thread(target=backend.serve_forever, daemon=True)
        thread.start()
        raw = b'{ "signals": { "environmental": {"webdriver":false} }, "siteKey": "test" }'
        try:
            with capture_server(f'http://127.0.0.1:{backend.server_port}', 'invisible') as (server, url):
                req = urllib.request.Request(url + 'api/score', data=raw,
                    headers={'Content-Type': 'application/json', 'Accept-Language': 'en-US'})
                with urllib.request.urlopen(req) as response:
                    self.assertEqual(response.status, 200)
                self.assertEqual(received['body'], raw)
                self.assertEqual(received['language'], 'en-US')
                self.assertEqual(received['ip'], server.client_ip)
                self.assertEqual(server.records[0]['request']['signals'], json.loads(raw)['signals'])
        finally:
            backend.shutdown()
            backend.server_close()
            thread.join()

    def test_errors_are_not_counted_as_detection_outcomes(self):
        allowed = sample()
        blocked = copy.deepcopy(allowed)
        blocked['capture']['tokenValid'] = None
        blocked['capture']['response'].update(success=False, score=0.9)
        failed = {**copy.deepcopy(blocked), 'error': 'proof failed'}
        group = next(iter(summarize([allowed, blocked, failed]).values()))
        self.assertEqual((group['attempts'], group['completed'], group['errors']), (3, 2, 1))
        self.assertEqual(group['validTokens'], 1)
        self.assertEqual(group['scores'], [0.1, 0.9])

    def test_baseline_blocks_are_not_counted_as_additional_experimental_blocks(self):
        baseline = sample()
        baseline['capture']['response']['score'] = 0.6
        baseline['capture']['response']['experimental']['wouldBlock'] = True
        candidate = sample()
        candidate['capture']['response']['experimental']['wouldBlock'] = True
        group = next(iter(summarize([baseline, candidate]).values()))
        self.assertEqual(group['experimentalWouldBlock'], 2)
        self.assertEqual(group['additionalExperimentalBlocks'], 1)

    def test_secret_stays_backend_only_and_saved_token_is_removed(self):
        record = sample()['capture']
        record.update(httpStatus=200)
        record['response']['token'] = 'issued-token'
        server = SimpleNamespace(records=[record], backend='http://127.0.0.1:3000', client_ip='192.0.2.1')
        with patch('camoufox_bench.request', return_value=(200, {}, b'{"valid":true}')) as send:
            captured = finish_capture(server, 'private-test-secret')
        self.assertTrue(captured['tokenValid'])
        self.assertEqual(send.call_args.args[1]['secret'], 'private-test-secret')
        self.assertNotIn('issued-token', json.dumps(captured))
        self.assertNotIn('private-test-secret', json.dumps(captured))

    def test_rejected_token_is_an_error_not_a_successful_measurement(self):
        record = sample()['capture']
        record.update(httpStatus=200)
        record['response']['token'] = 'invalid-token'
        server = SimpleNamespace(records=[record], backend='http://127.0.0.1:3000', client_ip='192.0.2.1')
        with patch('camoufox_bench.request', return_value=(200, {}, b'{"valid":false}')):
            with self.assertRaisesRegex(RuntimeError, 'valid token'):
                finish_capture(server, 'test-secret')
        self.assertNotIn('token', record['response'])

    def test_expected_client_version_mismatch_fails_the_capture(self):
        record = sample()['capture']
        record.update(httpStatus=200)
        server = SimpleNamespace(
            records=[record], backend='http://127.0.0.1:3000', client_ip='192.0.2.1',
            client_sha256='a' * 64, client_version='1.51.3',
            expected_client_version='1.51.4',
        )
        with self.assertRaisesRegex(RuntimeError, 'Expected FCaptcha client 1.51.4'):
            finish_capture(server, 'test-secret')

    def test_failed_capture_retains_verification_reason_without_token(self):
        record = sample()['capture']
        record['response']['token'] = 'issued-token'
        record['tokenVerification'] = {'valid': False, 'reason': 'ip_mismatch'}
        captured = {}

        attach_failed_captures(captured, SimpleNamespace(records=[record]))

        self.assertTrue(captured['failedCaptures'][0]['tokenIssued'])
        self.assertEqual(
            captured['failedCaptures'][0]['tokenVerification']['reason'],
            'ip_mismatch',
        )
        self.assertNotIn('issued-token', json.dumps(captured))

    def test_log_diagnostics_are_joined_by_sample_not_position(self):
        captured = sample()
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory)/'server.log'
            path.write_text('Server started\n' + '\n'.join(json.dumps(entry) for entry in [
                {'event': 'verdict', 'siteKey': 'other', 'score': 0.9},
                {'event': 'verdict', 'siteKey': 'sample-site', 'score': 0.1,
                 'detections': [{'category': 'automation', 'score': 0.5, 'confidence': 0.4}]},
            ]))
            attach_verdict_log(captured, path)
        self.assertEqual(captured['capture']['verdictLog']['score'], 0.1)
        group = next(iter(summarize([captured]).values()))
        self.assertEqual(len(group['detections']), 1)


if __name__ == '__main__':
    unittest.main()
