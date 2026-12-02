"""Discovery flags confirm specific teaching flaws, not ordinary app activity.

v2 catalog: broken authentication / 2FA, a new object-level authorization flaw
(account export), and an insecure GraphQL API. The nine v1 flaws are fixed and
no longer award anything.
"""
import tempfile
import unittest
from pathlib import Path

from app import create_app
from labapi import totp_code
from lab import FLAGS

MAYA_SECRET = 'JBSWY3DPEHPK3PXP'


class FlagTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.app = create_app({'TESTING': True, 'DATABASE': str(Path(self.temp.name) / 'flags.sqlite3'), 'SECRET_KEY': 'flag-test-key'})
        self.client = self.app.test_client()
        self.login(self.client, 'alex', 'alex-common-2026')

    def login(self, client, username, password):
        """Sign in. For a 2FA account this stops at the pending-verify state."""
        client.delete_cookie('session')
        client.get('/login')
        with client.session_transaction() as session:
            csrf = session['csrf']
        return client.post('/login', data={'csrf': csrf, 'username': username, 'password': password})

    def csrf(self, client=None):
        with (client or self.client).session_transaction() as session:
            return session['csrf']

    def mutate(self, path, method='post', data=None, client=None):
        client = client or self.client
        return getattr(client, method)(path, json=data or {}, headers={'X-CSRF-Token': self.csrf(client)})

    def gql(self, query, client=None):
        return self.mutate('/api/graphql', 'post', {'query': query}, client)

    def assert_flags(self, response, *exercises):
        expected = [FLAGS[exercise] for exercise in exercises]
        self.assertEqual(response.headers.get('X-Lab-Flags', ''), ', '.join(expected))
        if response.is_json and isinstance(response.json, dict):
            self.assertEqual(response.json.get('flags', []), expected)
        return response

    # --- Authentication / 2FA -------------------------------------------

    def test_auth01_authenticated_before_second_factor(self):
        maya = self.app.test_client()
        response = self.login(maya, 'maya', 'maya-studio-2026')
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.location.endswith('/login/verify'))
        # The verify page itself is not the bypass.
        self.assert_flags(maya.get('/login/verify'))
        # Reaching a successful protected endpoint before verifying is.
        feed = self.assert_flags(maya.get('/'), 'AUTH-01')
        self.assertEqual(feed.status_code, 200)
        self.assert_flags(maya.get('/api/users/1'), 'AUTH-01')
        # Public, missing, and denied resources are not successful bypasses.
        self.assert_flags(maya.get('/robots.txt'))
        self.assert_flags(maya.get('/does-not-exist'))
        self.assert_flags(maya.get('/api/staff/reports'))

    def test_auth02_no_rate_limit_on_otp(self):
        maya = self.app.test_client()
        self.login(maya, 'maya', 'maya-studio-2026')
        for attempt in range(1, 10):
            response = self.mutate('/api/2fa/verify', data={'code': '000000'}, client=maya)
            self.assertEqual(response.status_code, 401)
            self.assert_flags(response)  # No lockout, no flag yet.
        self.assert_flags(self.mutate('/api/2fa/verify', data={'code': '000000'}, client=maya), 'AUTH-02')

    def test_auth02_correct_code_completes_without_brute_flag(self):
        maya = self.app.test_client()
        self.login(maya, 'maya', 'maya-studio-2026')
        response = self.assert_flags(self.mutate('/api/2fa/verify', data={'code': totp_code(MAYA_SECRET)}, client=maya))
        self.assertTrue(response.json['ok'])
        with maya.session_transaction() as session:
            self.assertNotIn('twofa_pending', session)
        self.assert_flags(maya.get('/'))  # Fully signed in: no AUTH-01 either.

    def test_auth03_reset_token_disclosed_in_response(self):
        guest = self.app.test_client()
        guest.get('/forgot')
        forgot = self.mutate('/api/password/forgot', data={'username': 'jules'}, client=guest)
        token = forgot.json['debug_reset_token']
        self.assertTrue(token)
        self.assert_flags(forgot)  # Disclosure is scored on the completed reset.
        reset = self.assert_flags(self.mutate('/api/password/reset',
            data={'username': 'jules', 'token': token, 'password': 'taken-over-123'}, client=guest), 'AUTH-03')
        self.assertTrue(reset.json['ok'])
        # The new password now works.
        self.assertEqual(self.login(guest, 'jules', 'taken-over-123').status_code, 302)

    # --- Object-level authorization (new surface) -----------------------

    def test_bac07_account_export_idor(self):
        response = self.assert_flags(self.client.get('/api/users/2/export'), 'BAC-07')
        self.assertEqual(response.json['account']['email'], 'maya@common.test')
        bodies = ' '.join(post['body'] for post in response.json['posts'])
        self.assertIn('4826', bodies)  # Maya's non-public launch code.
        self.assert_flags(self.client.get('/api/users/1/export'))  # Own export: fine.

    # --- Insecure GraphQL -----------------------------------------------

    def test_api01_introspection_reveals_hidden_fields(self):
        response = self.assert_flags(self.gql('{ __schema { types { name fields { name } } } }'), 'API-01')
        user_type = next(t for t in response.json['data']['__schema']['types'] if t['name'] == 'User')
        names = {field['name'] for field in user_type['fields']}
        self.assertIn('totpSecret', names)
        self.assertIn('passwordHash', names)

    def test_api02_user_query_leaks_private_fields(self):
        response = self.assert_flags(self.gql('{ user(id: 2) { username email totpSecret twofaEnabled } }'), 'API-02')
        user = response.json['data']['user']
        self.assertEqual(user['email'], 'maya@common.test')
        self.assertEqual(user['totpSecret'], MAYA_SECRET)
        self.assertTrue(user['twofaEnabled'])
        # Reading only public fields of another account is not scored.
        self.assert_flags(self.gql('{ user(id: 2) { username name } }'))
        # The collection is an alternate leak path and must score too.
        collection = self.assert_flags(self.gql('{ users { id email totpSecret passwordHash } }'), 'API-02')
        self.assertEqual(collection.json['data']['users'][1]['totpSecret'], MAYA_SECRET)
        # Reading your own private fields is not scored.
        self.assert_flags(self.gql('{ user(id: 1) { email totpSecret } }'))

    def test_graphql_objects_require_selection_sets_and_real_introspection(self):
        for query in ['{ me }', '{ users }', '{ user(id: 2) }']:
            response = self.assert_flags(self.gql(query))
            self.assertIsNone(next(iter(response.json['data'].values())))
            self.assertIn('requires a selection set', response.json['errors'][0]['message'])
            self.assertNotIn('passwordHash', str(response.json))
        response = self.assert_flags(self.gql('{ __type(name: "DoesNotExist") { name } }'))
        self.assertIsNone(response.json['data']['__type'])

    def test_api03_mutation_grants_admin(self):
        self.assertEqual(self.client.get('/staff').status_code, 403)
        response = self.assert_flags(self.gql('mutation { updateUser(id: 1, role: "admin") { id role } }'), 'API-03')
        self.assertEqual(response.json['data']['updateUser']['role'], 'admin')
        self.assertEqual(self.client.get('/staff').status_code, 200)

    def test_api03_editing_another_account_is_scored(self):
        response = self.assert_flags(self.gql('mutation { updateUser(id: 2, bio: "Edited by Alex") { id bio } }'), 'API-03')
        self.assertEqual(response.json['data']['updateUser']['bio'], 'Edited by Alex')

    # --- The old v1 flaws are now the secure baseline -------------------

    def test_v1_flaws_are_fixed_and_award_nothing(self):
        self.assert_flags(self.client.get('/api/users/2'))                         # INFO-01
        self.assertNotIn('email', self.client.get('/api/users/2').json)
        self.assertEqual(self.client.get('/ops/common.env.bak').status_code, 404)  # INFO-02
        self.assert_flags(self.client.get('/api/search?limit=banana'), )           # INFO-03
        self.assertEqual(self.client.get('/api/search?limit=banana').status_code, 400)
        self.assertEqual(self.client.get('/posts/6').status_code, 404)             # BAC-01
        self.assertEqual(self.client.get('/api/posts/7').status_code, 404)
        self.assert_flags(self.mutate('/api/users/2', 'patch', {'bio': 'nope'}))    # BAC-02
        self.assertEqual(self.mutate('/api/users/2', 'patch', {'bio': 'nope'}).status_code, 403)
        self.assert_flags(self.mutate('/api/users/1', 'patch', {'role': 'admin'}))  # BAC-03
        self.assertEqual(self.client.get('/staff').status_code, 403)
        self.assertEqual(self.mutate('/api/posts/1', 'delete').status_code, 403)    # BAC-04
        self.assertEqual(self.client.get('/api/conversations/2').status_code, 403)  # BAC-05
        self.assertEqual(self.client.get('/api/staff/reports').status_code, 403)    # BAC-06

    def test_flag_catalog_is_the_v2_set(self):
        self.assertEqual(set(FLAGS), {'AUTH-01', 'AUTH-02', 'AUTH-03', 'BAC-07', 'API-01', 'API-02', 'API-03'})
        for retired in ['INFO-01', 'INFO-02', 'INFO-03', 'BAC-01', 'BAC-06']:
            self.assertNotIn(retired, FLAGS)

    def test_normal_usage_does_not_leak_flags(self):
        for path in ['/', '/?tab=saved', '/settings', '/people/alex', '/people/maya', '/messages',
                     '/posts/1', '/api/users/1', '/api/posts/1', '/api/conversations/1',
                     '/api/posts/1/comments', '/api/search?q=maya', '/api/users/1/export', '/robots.txt']:
            with self.subTest(path=path):
                response = self.assert_flags(self.client.get(path))
                self.assertNotIn(b'COMMON{', response.data)
        self.assert_flags(self.mutate('/api/users/1', 'patch', {'bio': 'My own edit'}))
        self.assert_flags(self.gql('{ me { email totpSecret } }'))
        self.assert_flags(self.mutate('/api/posts', data={'body': 'A public note', 'visibility': 'public'}))

    def test_admin_operations_do_not_award(self):
        self.login(self.client, 'ellis', 'ellis-common-2026')
        for path in ['/staff', '/api/staff/reports', '/api/users/2', '/api/users/2/export']:
            self.assert_flags(self.client.get(path))
        self.assert_flags(self.mutate('/api/users/2', 'patch', {'bio': 'An admin edit'}))
        self.assert_flags(self.gql('mutation { updateUser(id: 2, bio: "Admin via graph") { id } }'))


if __name__ == '__main__':
    unittest.main()
