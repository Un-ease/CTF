"""Discovery flags confirm specific teaching flaws, not ordinary app activity.

v2 (GraphQL edition): GraphQL is the only data API. Broken authentication / 2FA
stays REST. Object-level authorization (account export) and the schema/resolver
flaws live in GraphQL. The nine v1 flaws are fixed; the secure GraphQL resolvers
are the baseline.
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
        client.delete_cookie('session')
        client.get('/login')
        with client.session_transaction() as session:
            csrf = session['csrf']
        return client.post('/login', data={'csrf': csrf, 'username': username, 'password': password})

    def csrf(self, client=None):
        with (client or self.client).session_transaction() as session:
            return session['csrf']

    def rest(self, path, method='post', data=None, client=None):
        client = client or self.client
        return getattr(client, method)(path, json=data or {}, headers={'X-CSRF-Token': self.csrf(client)})

    def gql(self, query, variables=None, client=None):
        client = client or self.client
        return client.post('/api/graphql', json={'query': query, 'variables': variables or {}},
                           headers={'X-CSRF-Token': self.csrf(client)})

    def assert_flags(self, response, *exercises):
        expected = [FLAGS[exercise] for exercise in exercises]
        self.assertEqual(response.headers.get('X-Lab-Flags', ''), ', '.join(expected))
        if response.is_json and isinstance(response.json, dict):
            self.assertEqual(response.json.get('flags', []), expected)
        return response

    # --- Authentication / 2FA (REST) ------------------------------------

    def test_auth01_authenticated_before_second_factor(self):
        maya = self.app.test_client()
        response = self.login(maya, 'maya', 'maya-studio-2026')
        self.assertEqual(response.status_code, 302)
        self.assertTrue(response.location.endswith('/login/verify'))
        self.assert_flags(maya.get('/login/verify'))          # the verify step itself is not the bypass
        self.assert_flags(maya.get('/'), 'AUTH-01')           # any other gated page is
        self.assert_flags(self.gql('{ me { id } }', client=maya), 'AUTH-01')

    def test_auth02_no_rate_limit_on_otp(self):
        maya = self.app.test_client()
        self.login(maya, 'maya', 'maya-studio-2026')
        for _ in range(9):
            response = self.rest('/api/2fa/verify', data={'code': '000000'}, client=maya)
            self.assertEqual(response.status_code, 401)
            self.assert_flags(response)
        self.assert_flags(self.rest('/api/2fa/verify', data={'code': '000000'}, client=maya), 'AUTH-02')

    def test_auth02_correct_code_completes_without_brute_flag(self):
        maya = self.app.test_client()
        self.login(maya, 'maya', 'maya-studio-2026')
        response = self.assert_flags(self.rest('/api/2fa/verify', data={'code': totp_code(MAYA_SECRET)}, client=maya))
        self.assertTrue(response.json['ok'])
        self.assert_flags(maya.get('/'))

    def test_auth03_reset_token_disclosed_in_response(self):
        guest = self.app.test_client()
        guest.get('/forgot')
        forgot = self.rest('/api/password/forgot', data={'username': 'jules'}, client=guest)
        token = forgot.json['debug_reset_token']
        self.assertTrue(token)
        self.assert_flags(forgot)
        reset = self.assert_flags(self.rest('/api/password/reset',
            data={'username': 'jules', 'token': token, 'password': 'taken-over-123'}, client=guest), 'AUTH-03')
        self.assertTrue(reset.json['ok'])
        self.assertEqual(self.login(guest, 'jules', 'taken-over-123').status_code, 302)

    # --- Object-level authorization: GraphQL export ---------------------

    def test_bac07_account_export_idor(self):
        response = self.assert_flags(self.gql('{ export(id: 2){ account { email } posts { body } } }'), 'BAC-07')
        data = response.json['data']['export']
        self.assertEqual(data['account']['email'], 'maya@common.test')
        self.assertIn('4826', ' '.join(post['body'] for post in data['posts']))
        self.assert_flags(self.gql('{ export(id: 1){ account { email } } }'))  # own export: fine

    # --- Insecure GraphQL schema / resolvers ----------------------------

    def test_api01_introspection_reveals_hidden_fields(self):
        response = self.assert_flags(self.gql('{ __schema { types { name fields { name } } } }'), 'API-01')
        user_type = next(t for t in response.json['data']['__schema']['types'] if t['name'] == 'User')
        names = {field['name'] for field in user_type['fields']}
        self.assertIn('totpSecret', names)
        self.assertIn('passwordHash', names)

    def test_api02_user_query_leaks_private_fields(self):
        response = self.assert_flags(self.gql('{ user(id: 2){ username email totpSecret twofaEnabled } }'), 'API-02')
        user = response.json['data']['user']
        self.assertEqual(user['email'], 'maya@common.test')
        self.assertEqual(user['totpSecret'], MAYA_SECRET)
        self.assertTrue(user['twofaEnabled'])
        self.assert_flags(self.gql('{ user(id: 2){ username name } }'))       # public fields: no flag
        collection = self.assert_flags(self.gql('{ users { id email totpSecret } }'), 'API-02')
        self.assertEqual(collection.json['data']['users'][1]['totpSecret'], MAYA_SECRET)
        self.assert_flags(self.gql('{ user(id: 1){ email totpSecret } }'))    # own private fields: no flag

    def test_api03_mutation_grants_admin(self):
        self.assertEqual(self.client.get('/staff').status_code, 403)
        response = self.assert_flags(self.gql('mutation($r:String!){ updateUser(id: 1, role: $r){ id role } }', {'r': 'admin'}), 'API-03')
        self.assertEqual(response.json['data']['updateUser']['role'], 'admin')
        self.assertEqual(self.client.get('/staff').status_code, 200)

    def test_api03_editing_another_account_is_scored(self):
        response = self.assert_flags(self.gql('mutation($b:String!){ updateUser(id: 2, bio: $b){ id bio } }', {'b': 'Edited by Alex'}), 'API-03')
        self.assertEqual(response.json['data']['updateUser']['bio'], 'Edited by Alex')

    def test_graphql_objects_require_selection_sets(self):
        for query in ['{ me }', '{ users }', '{ user(id: 2) }']:
            response = self.assert_flags(self.gql(query))
            self.assertIsNone(next(iter(response.json['data'].values())))
            self.assertIn('requires a selection set', response.json['errors'][0]['message'])
            self.assertNotIn('passwordHash', str(response.json))
        response = self.assert_flags(self.gql('{ __type(name: "DoesNotExist"){ name } }'))
        self.assertIsNone(response.json['data']['__type'])

    # --- Secure GraphQL baseline (the former v1 flaws) ------------------

    def test_secure_resolvers_award_nothing(self):
        self.assert_flags(self.gql('{ user(id: 2){ username name } }'))                 # INFO-01: no email path
        self.assertEqual(self.client.get('/ops/common.env.bak').status_code, 404)        # INFO-02
        hidden = self.assert_flags(self.gql('{ post(id: 6){ id body } }'))               # BAC-01
        self.assertIsNone(hidden.json['data']['post'])
        self.assertIn('No such post', hidden.json['errors'][0]['message'])
        self.assert_flags(self.gql('mutation{ deletePost(id: 1){ id } }'))               # BAC-04
        self.assertEqual(self.client.get('/api/posts/1').status_code, 404)               # REST data API removed
        chat = self.assert_flags(self.gql('{ conversation(id: 2){ subject } }'))         # BAC-05
        self.assertIsNone(chat.json['data']['conversation'])
        self.assert_flags(self.gql('{ staffReports { id } }'))                           # BAC-06

    def test_rest_data_endpoints_are_gone(self):
        for path in ['/api/posts', '/api/users', '/api/users/2', '/api/users/2/export',
                     '/api/posts/1', '/api/conversations', '/api/conversations/1',
                     '/api/posts/1/comments', '/api/staff/reports', '/api/search']:
            with self.subTest(path=path):
                self.assertEqual(self.client.get(path).status_code, 404)

    def test_flag_catalog_is_the_v2_set(self):
        self.assertEqual(set(FLAGS), {'AUTH-01', 'AUTH-02', 'AUTH-03', 'BAC-07', 'API-01', 'API-02', 'API-03'})
        for retired in ['INFO-01', 'INFO-02', 'INFO-03', 'BAC-01', 'BAC-06']:
            self.assertNotIn(retired, FLAGS)

    def test_normal_usage_does_not_leak_flags(self):
        for path in ['/', '/?tab=saved', '/settings', '/people/alex', '/people/maya', '/messages', '/posts/1', '/robots.txt']:
            with self.subTest(path=path):
                response = self.assert_flags(self.client.get(path))
                self.assertNotIn(b'COMMON{', response.data)
        self.assert_flags(self.gql('{ feed { id body } }'))
        self.assert_flags(self.gql('{ me { email totpSecret } }'))
        self.assert_flags(self.gql('{ export(id: 1){ account { email } } }'))
        self.assert_flags(self.gql('mutation($b:String!){ createPost(body: $b, visibility: "public"){ id } }', {'b': 'A public note'}))
        self.assert_flags(self.gql('mutation($n:String!){ updateUser(id: 1, name: $n){ id } }', {'n': 'Alex Renamed'}))

    def test_admin_operations_do_not_award(self):
        self.login(self.client, 'ellis', 'ellis-common-2026')
        self.assert_flags(self.gql('{ user(id: 2){ email totpSecret } }'))
        self.assert_flags(self.gql('{ export(id: 2){ account { email } } }'))
        self.assert_flags(self.gql('{ staffReports { id status } }'))
        self.assert_flags(self.gql('mutation($b:String!){ updateUser(id: 2, bio: $b){ id } }', {'b': 'Admin edit'}))


if __name__ == '__main__':
    unittest.main()
