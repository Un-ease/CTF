"""Regression tests: pages, auth/CSRF, the GraphQL data API, and v2 happy paths."""
import tempfile
import unittest
from pathlib import Path

from app import create_app
from labapi import totp_code


class CommonTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.app = create_app({'TESTING': True, 'DATABASE': str(Path(self.temp.name) / 'test.sqlite3'), 'SECRET_KEY': 'test-signing-key'})
        self.client = self.app.test_client()
        self.client.get('/login')
        with self.client.session_transaction() as session:
            csrf = session['csrf']
        response = self.client.post('/login', data={'username': 'alex', 'password': 'alex-common-2026', 'csrf': csrf})
        self.assertEqual(response.status_code, 302)
        self.client.get('/')

    def tearDown(self):
        self.temp.cleanup()

    def csrf(self):
        with self.client.session_transaction() as session:
            return session['csrf']

    def rest(self, path, method='post', data=None):
        return getattr(self.client, method)(path, json=data or {}, headers={'X-CSRF-Token': self.csrf()})

    def gql(self, query, variables=None):
        return self.client.post('/api/graphql', json={'query': query, 'variables': variables or {}},
                                headers={'X-CSRF-Token': self.csrf()})

    def data(self, query, variables=None):
        response = self.gql(query, variables)
        self.assertNotIn('errors', response.json, response.json)
        return response.json['data']

    # --- Pages and auth boundaries --------------------------------------

    def test_pages_and_assets(self):
        for path in ['/', '/?tab=saved', '/people/alex', '/people/maya', '/settings', '/messages', '/posts/1',
                     '/static/style.css', '/static/app.js', '/static/studio.svg', '/static/icons.svg']:
            with self.subTest(path=path):
                self.assertEqual(self.client.get(path).status_code, 200)
        self.assertEqual(self.client.get('/staff').status_code, 403)
        self.assertEqual(self.client.get('/people/nobody').status_code, 404)
        self.assertEqual(self.client.get('/posts/9999').status_code, 404)
        self.assertEqual(self.client.get('/posts/6').status_code, 404)  # hidden post

    def test_auth_and_csrf_boundaries(self):
        guest = self.app.test_client()
        self.assertEqual(guest.get('/').status_code, 302)
        guest.get('/login')
        with guest.session_transaction() as session:
            gcsrf = session['csrf']
        self.assertEqual(guest.post('/api/graphql', json={'query': '{ me { id } }'}, headers={'X-CSRF-Token': gcsrf}).status_code, 401)
        self.assertEqual(self.client.post('/api/graphql', json={'query': '{ me { id } }'}).status_code, 400)  # no CSRF
        self.rest('/logout')
        self.client.get('/login')  # regenerate a CSRF token for the now-anonymous session
        self.assertEqual(self.gql('{ me { id } }').status_code, 401)

    def test_non_ascii_invalid_csrf_is_rejected_without_traceback(self):
        guest = self.app.test_client()
        guest.get('/login')
        response = guest.post('/login', data={'csrf': 'é', 'username': 'alex', 'password': 'wrong'})
        self.assertEqual(response.status_code, 400)
        self.assertNotIn(b'TypeError', response.data)
        response = self.client.post('/api/graphql', json={'query': '{ me { id } }'}, headers={'X-CSRF-Token': 'é'})
        self.assertEqual(response.status_code, 400)
        self.assertIsNotNone(response.json.get('error'))

    def test_graphql_request_validation(self):
        for payload in [[], 'text', 42, {'query': 123}, {'query': ''}, {'query': '{ me { id } }', 'variables': []}]:
            with self.subTest(payload=payload):
                self.assertEqual(self.client.post('/api/graphql', json=payload, headers={'X-CSRF-Token': self.csrf()}).status_code, 400)

    def test_guest_pages_never_show_account_identity(self):
        guest = self.app.test_client()
        for path in ['/', '/?tab=saved', '/people/alex', '/settings', '/messages', '/posts/1', '/staff', '/login', '/signup']:
            with self.subTest(path=path):
                response = guest.get(path, follow_redirects=True)
                self.assertEqual(response.status_code, 200)
                self.assertIn(b'class="auth-form"', response.data)
                self.assertNotIn(b'Alex Morgan', response.data)

    def test_logout_clears_identity_and_protected_pages(self):
        self.rest('/logout')
        for path in ['/', '/settings', '/messages', '/people/alex']:
            with self.subTest(path=path):
                response = self.client.get(path, follow_redirects=True)
                self.assertIn(b'class="auth-form"', response.data)
                self.assertNotIn(b'Alex Morgan', response.data)
        self.assertEqual(self.gql('{ me { id } }').status_code, 401)

    def test_invalid_session_does_not_authenticate(self):
        guest = self.app.test_client()
        guest.set_cookie('session', 'invalid-cookie')
        self.assertEqual(guest.get('/').location, '/login')
        with guest.session_transaction() as session:
            session['user_id'] = 99999
        self.assertEqual(guest.get('/').location, '/login')

    def test_signup(self):
        guest = self.app.test_client()
        guest.get('/signup')
        with guest.session_transaction() as session:
            csrf = session['csrf']
        result = guest.post('/signup', data={'csrf': csrf, 'username': 'newneighbor', 'name': 'New Neighbor', 'email': 'new@common.test', 'password': 'neighbor-pass'})
        self.assertEqual(result.status_code, 302)
        self.assertIn(b'New Neighbor', guest.get('/people/newneighbor').data)

    def test_signup_normalizes_names_before_length_validation(self):
        guest = self.app.test_client()
        guest.get('/signup')
        with guest.session_transaction() as session:
            csrf = session['csrf']
        result = guest.post('/signup', data={'csrf': csrf, 'username': 'longname',
            'name': ' ' * 80 + 'Neighbor', 'email': 'long@common.test', 'password': 'neighbor-pass'})
        self.assertEqual(result.status_code, 302)
        self.assertIn(b'Neighbor', guest.get('/settings').data)

    # --- GraphQL data workflows -----------------------------------------

    def test_create_post_comment_like_save(self):
        post_id = self.data('mutation($b:String!){ createPost(body: $b, visibility: "public"){ id } }', {'b': 'Hello neighborhood'})['createPost']['id']
        self.assertIn(b'Hello neighborhood', self.client.get('/').data)
        self.assertTrue(self.data('mutation($id:Int!){ toggleReaction(postId: $id, action: "like"){ active } }', {'id': post_id})['toggleReaction']['active'])
        self.assertFalse(self.data('mutation($id:Int!){ toggleReaction(postId: $id, action: "like"){ active } }', {'id': post_id})['toggleReaction']['active'])
        self.data('mutation($id:Int!){ toggleReaction(postId: $id, action: "save"){ active } }', {'id': post_id})
        self.assertIn(b'Hello neighborhood', self.client.get('/?tab=saved').data)
        comments = self.data('mutation($id:Int!,$b:String!){ addComment(postId: $id, body: $b){ body } }', {'id': post_id, 'b': 'A reply'})['addComment']
        self.assertEqual(comments[0]['body'], 'A reply')

    def test_own_settings_and_messages(self):
        self.data('mutation($b:String!){ updateUser(id: 1, bio: $b){ id } }', {'b': 'New bio'})
        self.assertEqual(self.data('{ me { bio } }')['me']['bio'], 'New bio')
        reply = self.data('mutation($b:String!){ sendMessage(conversationId: 1, body: $b){ messages { body } } }', {'b': 'See you Saturday'})
        self.assertEqual(reply['sendMessage']['messages'][-1]['body'], 'See you Saturday')

    def test_profile_validation(self):
        for variables in [{'name': ''}, {'name': '   '}, {'email': 'invalid'}]:
            key = next(iter(variables))
            with self.subTest(variables=variables):
                response = self.gql(f'mutation($v:String!){{ updateUser(id: 1, {key}: $v){{ id }} }}', {'v': variables[key]})
                self.assertIn('errors', response.json)
        self.assertIn('errors', self.gql('mutation($e:String!){ updateUser(id: 1, email: $e){ id } }', {'e': 'maya@common.test'}).json)
        self.assertIn('errors', self.gql('mutation($b:String!){ updateUser(id: 9999, bio: $b){ id } }', {'b': 'x'}).json)

    def test_new_posts_first(self):
        new_id = self.data('mutation($b:String!){ createPost(body: $b, visibility: "public"){ id } }', {'b': 'Newest public note'})['createPost']['id']
        page = self.client.get('/').data
        self.assertLess(page.index(f'id="post-{new_id}"'.encode()), page.index(b'id="post-4"'))
        self.assertIn(b'<time datetime=', page)

    def test_delete_cleans_up_related_data(self):
        from db import get_db
        self.data('mutation{ toggleReaction(postId: 4, action: "save"){ active } }')
        self.data('mutation{ toggleReaction(postId: 4, action: "like"){ active } }')
        self.assertEqual(self.data('mutation{ deletePost(id: 4){ id } }')['deletePost']['id'], 4)
        with self.app.app_context():
            for table in ['likes', 'saves', 'comments', 'reports']:
                with self.subTest(table=table):
                    self.assertEqual(get_db().execute(f'SELECT count(*) FROM {table} WHERE post_id=4').fetchone()[0], 0)

    def test_output_escaping(self):
        self.data('mutation($b:String!){ createPost(body: $b, visibility: "public"){ id } }', {'b': '<script>alert(1)</script>'})
        page = self.client.get('/').data
        self.assertIn(b'&lt;script&gt;', page)
        self.assertNotIn(b'<script>alert(1)</script>', page)

    def test_reset(self):
        self.data('mutation{ deletePost(id: 4){ id } }')
        self.assertEqual(self.client.get('/posts/4').status_code, 404)
        result = self.app.test_cli_runner().invoke(args=['reset-db', '--yes'])
        self.assertEqual(result.exit_code, 0, result.output)
        self.assertEqual(self.client.get('/posts/4').status_code, 200)

    # --- Secure GraphQL baseline (former v1 flaws) ----------------------

    def test_secure_baseline(self):
        self.assertIn('errors', self.gql('{ post(id: 6){ id } }').json)                       # BAC-01 hidden
        self.assertIn('errors', self.gql('mutation{ deletePost(id: 1){ id } }').json)          # BAC-04 not owner
        self.assertIn('errors', self.gql('{ conversation(id: 2){ subject } }').json)           # BAC-05 not member
        self.assertIn('errors', self.gql('{ staffReports { id } }').json)                      # BAC-06 not staff
        user = self.data('{ user(id: 2){ username } }')['user']                                # INFO-01: email not forced
        self.assertNotIn('email', user)

    # --- v2 happy paths --------------------------------------------------

    def test_twofa_enable_disable_and_login_flow(self):
        secret = self.rest('/api/2fa/enable').json['secret']
        self.rest('/logout')
        self.client.get('/login')
        with self.client.session_transaction() as session:
            csrf = session['csrf']
        login = self.client.post('/login', data={'csrf': csrf, 'username': 'alex', 'password': 'alex-common-2026'})
        self.assertTrue(login.location.endswith('/login/verify'))
        verify = self.rest('/api/2fa/verify', data={'code': totp_code(secret)})
        self.assertTrue(verify.json['ok'])
        self.assertEqual(self.client.get('/').status_code, 200)

    def test_admin_can_edit_and_set_roles_via_graphql(self):
        admin = self.app.test_client()
        admin.get('/login')
        with admin.session_transaction() as session:
            csrf = session['csrf']
        admin.post('/login', data={'csrf': csrf, 'username': 'ellis', 'password': 'ellis-common-2026'})
        with admin.session_transaction() as session:
            csrf = session['csrf']
        response = admin.post('/api/graphql', json={
            'query': 'mutation($r:String!){ updateUser(id: 2, role: $r){ id role } }', 'variables': {'r': 'admin'}},
            headers={'X-CSRF-Token': csrf})
        self.assertNotIn('errors', response.json)
        self.assertNotIn('flags', response.json)  # admin role change is legitimate
        self.assertEqual(response.json['data']['updateUser']['role'], 'admin')


if __name__ == '__main__':
    unittest.main()
