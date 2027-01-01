"""Offline tests: no credentials, browser or network required."""
import unittest
from urllib.parse import parse_qs, urlencode, urlsplit
from oauth_pkce import Config, OAuthClient, OAuthError, challenge_s256


class PKCETests(unittest.TestCase):
    def setUp(self):
        self.calls = []
        self.now = 100.0
        self.config = Config('test-id', 'test-secret',
                             'https://example.org/oauth/mercadolivre/callback')
        self.client = OAuthClient(self.config, self.transport, lambda: self.now)

    def transport(self, payload):
        self.calls.append(payload)
        return dict(access_token='test-access', refresh_token='test-refresh', expires_in=3600)

    def start(self):
        return parse_qs(urlsplit(self.client.start()).query)

    def complete(self, state):
        self.client.complete(urlencode(dict(state=state, code='test-code')))

    def test_rfc7636_vector(self):
        self.assertEqual(challenge_s256('dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk'),
                         'E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM')

    def test_pkce_exchange(self):
        query = self.start()
        self.assertEqual(query['code_challenge_method'], ['S256'])
        self.assertNotIn('client_secret', query)
        self.assertNotIn('code_verifier', query)
        self.complete(query['state'][0])
        payload = self.calls[0]
        self.assertEqual(challenge_s256(payload['code_verifier']), query['code_challenge'][0])
        self.assertEqual(payload['redirect_uri'], self.config.redirect_uri)
        self.assertEqual(self.client.access_token(), 'test-access')

    def test_wrong_state_no_exchange(self):
        self.start()
        with self.assertRaises(OAuthError):
            self.complete('wrong')
        self.assertEqual(self.calls, [])

    def test_expired_state(self):
        state = self.start()['state'][0]
        self.now += 601
        with self.assertRaises(OAuthError):
            self.complete(state)
        self.assertEqual(self.calls, [])

    def test_replay_rejected(self):
        state = self.start()['state'][0]
        self.complete(state)
        with self.assertRaises(OAuthError):
            self.complete(state)
        self.assertEqual(len(self.calls), 1)

    def test_duplicate_state_rejected(self):
        state = self.start()['state'][0]
        with self.assertRaises(OAuthError):
            self.client.complete(urlencode([('state', state), ('state', state), ('code', 'x')]))
        self.assertEqual(self.calls, [])

    def test_denial_consumes_state(self):
        state = self.start()['state'][0]
        with self.assertRaises(OAuthError):
            self.client.complete(urlencode(dict(state=state, error='access_denied')))
        with self.assertRaises(OAuthError):
            self.complete(state)
        self.assertEqual(self.calls, [])

    def test_refresh(self):
        self.complete(self.start()['state'][0])
        self.now += 3550
        self.client.access_token()
        self.assertEqual(self.calls[-1]['grant_type'], 'refresh_token')

    def test_refresh_failure_clears_tokens(self):
        self.complete(self.start()['state'][0])
        self.now += 3550
        def fail(payload):
            raise OAuthError('test')
        self.client.transport = fail
        with self.assertRaises(OAuthError):
            self.client.access_token()
        self.assertFalse(self.client.status()['authorized'])

    def test_status_no_secrets(self):
        self.complete(self.start()['state'][0])
        self.assertEqual(set(self.client.status()), {'authorized', 'expires_in'})
        self.assertNotIn('test-secret', repr(self.config))

    def test_invalid_redirects(self):
        for url in ('http://example.org/oauth/mercadolivre/callback',
                    'https://example.org/',
                    'https://example.org/oauth/mercadolivre/callback?x=1',
                    'https://a:b@example.org/oauth/mercadolivre/callback'):
            with self.subTest(url=url), self.assertRaises(OAuthError):
                Config('id', 'secret', url)

    def test_unique_requests(self):
        a, b = self.start(), self.start()
        self.assertNotEqual(a['state'], b['state'])
        self.assertNotEqual(a['code_challenge'], b['code_challenge'])

    def test_missing_code(self):
        state = self.start()['state'][0]
        with self.assertRaises(OAuthError):
            self.client.complete(urlencode(dict(state=state)))
        self.assertEqual(self.calls, [])

    def test_invalid_token_response(self):
        self.client.transport = lambda payload: {'expires_in': 60}
        with self.assertRaises(OAuthError):
            self.complete(self.start()['state'][0])
        self.assertFalse(self.client.status()['authorized'])


if __name__ == '__main__':
    unittest.main(verbosity=2)
