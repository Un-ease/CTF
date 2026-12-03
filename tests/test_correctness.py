"""Accidental correctness bugs, kept separate from intentional teaching flaws."""
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import patch

from app import create_app


class CorrectnessTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.database = str(Path(self.temp.name) / 'correctness.sqlite3')
        self.app = create_app({'TESTING': True, 'DATABASE': self.database, 'SECRET_KEY': 'correctness-key'})
        self.client = self.app.test_client()
        self.client.get('/login')
        with self.client.session_transaction() as session:
            csrf = session['csrf']
        self.client.post('/login', data={'csrf': csrf, 'username': 'alex', 'password': 'alex-common-2026'})
        self.client.get('/')

    def csrf(self, client=None):
        with (client or self.client).session_transaction() as session:
            return session['csrf']

    def gql(self, query, variables=None, client=None):
        client = client or self.client
        return client.post('/api/graphql', json={'query': query, 'variables': variables or {}},
                           headers={'X-CSRF-Token': self.csrf(client)})

    def data(self, query, variables=None, client=None):
        response = self.gql(query, variables, client)
        self.assertNotIn('errors', response.json, response.json)
        return response.json['data']

    def admin_client(self):
        admin = self.app.test_client()
        admin.get('/login')
        with admin.session_transaction() as session:
            csrf = session['csrf']
        admin.post('/login', data={'csrf': csrf, 'username': 'ellis', 'password': 'ellis-common-2026'})
        return admin

    def test_update_user_returns_the_actual_target(self):
        user = self.data('mutation($n:String!){ updateUser(id: 1, name: $n){ id username name email } }', {'n': 'Alexa Morgan'})['updateUser']
        self.assertEqual(user['id'], 1)
        self.assertEqual(user['username'], 'alex')
        self.assertEqual(user['name'], 'Alexa Morgan')
        self.assertEqual(user['email'], 'alex@common.test')
        self.assertEqual(self.data('{ me { name } }')['me']['name'], 'Alexa Morgan')

    def test_role_values_are_validated(self):
        # Unknown role values are rejected for everyone (member and admin).
        self.assertIn('errors', self.gql('mutation($r:String!){ updateUser(id: 1, role: $r){ id } }', {'r': 'administrator'}).json)
        admin = self.admin_client()
        self.assertIn('errors', self.gql('mutation($r:String!){ updateUser(id: 3, role: $r){ id } }', {'r': ''}, client=admin).json)
        self.assertEqual(self.data('mutation($r:String!){ updateUser(id: 3, role: $r){ role } }', {'r': 'admin'}, client=admin)['updateUser']['role'], 'admin')

    def test_malformed_emails_are_rejected(self):
        for email in ['@', 'a@@common.test', 'a b@common.test', 'a@']:
            with self.subTest(email=email):
                self.assertIn('errors', self.gql('mutation($e:String!){ updateUser(id: 1, email: $e){ id } }', {'e': email}).json)
        self.assertEqual(self.data('{ me { email } }')['me']['email'], 'alex@common.test')

    def test_email_uniqueness_is_case_insensitive(self):
        self.assertIn('errors', self.gql('mutation($e:String!){ updateUser(id: 1, email: $e){ id } }', {'e': ' MAYA@COMMON.TEST '}).json)
        self.assertEqual(self.data('{ me { email } }')['me']['email'], 'alex@common.test')
        self.assertEqual(self.data('mutation($e:String!){ updateUser(id: 1, email: $e){ email } }', {'e': ' NEW@COMMON.TEST '})['updateUser']['email'], 'new@common.test')

    def test_signup_rejects_case_variant_email_and_invalid_email(self):
        guest = self.app.test_client()
        guest.get('/signup')
        with guest.session_transaction() as session:
            csrf = session['csrf']
        for email in [' ALEX@COMMON.TEST ', '@', 'a@@common.test', 'a b@common.test']:
            with self.subTest(email=email):
                response = guest.post('/signup', data={'csrf': csrf, 'username': 'newneighbor',
                    'name': 'New Neighbor', 'email': email, 'password': 'neighbor-pass'})
                self.assertEqual(response.status_code, 200)
                self.assertIn(b'role="alert"', response.data)
        with closing(sqlite3.connect(self.database)) as db:
            self.assertEqual(db.execute('SELECT count(*) FROM users').fetchone()[0], 5)

    def test_signup_duplicate_race_returns_form_error_not_traceback(self):
        guest = self.app.test_client()
        guest.get('/signup')
        with guest.session_transaction() as session:
            csrf = session['csrf']

        def register_competing_user(_password):
            with closing(sqlite3.connect(self.database)) as db:
                db.execute('INSERT INTO users (username,name,email,password) VALUES (?,?,?,?)',
                           ('racinguser', 'Other Registration', 'race@common.test', 'test-only-hash'))
                db.commit()
            return 'test-only-hash'

        with patch('app.generate_password_hash', side_effect=register_competing_user):
            response = guest.post('/signup', data={'csrf': csrf, 'username': 'racinguser',
                'name': 'New Neighbor', 'email': 'race@common.test', 'password': 'neighbor-pass'})
        self.assertEqual(response.status_code, 200)
        self.assertIn(b'already in use', response.data)
        self.assertNotIn(b'Traceback', response.data)
        self.assertEqual(guest.get('/').status_code, 302)

    def test_malformed_signed_session_does_not_crash_or_select_a_user(self):
        for user_id in [[], {}, True, 1.0, '1']:
            with self.subTest(user_id=user_id):
                guest = self.app.test_client()
                with guest.session_transaction() as session:
                    session['user_id'] = user_id
                    session['csrf'] = 'valid-test-csrf'
                self.assertEqual(guest.get('/').status_code, 302)
        with self.client.session_transaction() as session:
            session['csrf'] = 42
        self.assertEqual(self.client.get('/settings').status_code, 200)
        with self.client.session_transaction() as session:
            self.assertIsInstance(session['csrf'], str)
        self.assertEqual(self.data('mutation($b:String!){ updateUser(id: 1, bio: $b){ id } }', {'b': 'Still works'})['updateUser']['id'], 1)

    def test_comment_and_message_authors_have_stable_identity(self):
        comment = self.data('{ comments(postId: 1){ body userId name username } }')['comments'][0]
        self.assertEqual(comment['name'], 'Nia Brooks')
        self.assertEqual(comment['userId'], 4)
        self.assertEqual(comment['username'], 'nia')
        message = self.data('{ conversation(id: 1){ messages { senderId username } } }')['conversation']['messages'][0]
        self.assertEqual(message['senderId'], 2)
        self.assertEqual(message['username'], 'maya')

    def test_avatar_uses_whitespace_separated_name_parts(self):
        self.data('mutation($n:String!){ updateUser(id: 1, name: $n){ id } }', {'n': 'Alex\tMorgan'})
        self.assertIn(b'aria-hidden="true">AM</span>', self.client.get('/settings').data)

    def test_graphql_is_post_only(self):
        self.assertEqual(self.client.get('/api/graphql').status_code, 405)


if __name__ == '__main__':
    unittest.main()
