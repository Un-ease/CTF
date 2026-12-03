"""Normal GraphQL data flows: feeds, search, posts, and conversations."""
import tempfile
import unittest
from pathlib import Path

from app import create_app


class ResourceTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.app = create_app({'TESTING': True, 'DATABASE': str(Path(self.temp.name) / 'test.sqlite3')})
        self.client = self.app.test_client()
        with self.client.session_transaction() as session:
            session['user_id'] = 1
            session['csrf'] = 'test-token'

    def gql(self, query, variables=None, client=None):
        client = client or self.client
        return client.post('/api/graphql', json={'query': query, 'variables': variables or {}},
                           headers={'X-CSRF-Token': 'test-token'})

    def data(self, query, variables=None):
        response = self.gql(query, variables)
        self.assertNotIn('errors', response.json, response.json)
        return response.json['data']

    def test_feed_and_posts(self):
        feed = self.data('{ feed { id visibility } }')['feed']
        self.assertTrue(all(post['visibility'] == 'public' for post in feed))
        self.assertIn(4, [post['id'] for post in feed])
        self.assertEqual(self.data('{ feed(tab: "saved"){ id } }')['feed'], [])
        self.assertEqual(self.data('{ post(id: 1){ id username } }')['post']['username'], 'maya')
        self.assertEqual([p['id'] for p in self.data('{ userPosts(id: 2){ id } }')['userPosts']], [1])

    def test_search_is_public_only(self):
        users = self.data('{ users(q: "maya"){ username name } }')['users']
        self.assertEqual(len(users), 1)
        self.assertEqual(users[0]['username'], 'maya')
        self.assertNotIn('email', users[0])
        self.assertNotIn('passwordHash', users[0])

    def test_start_read_reply_and_reuse(self):
        existing = self.data('mutation{ startConversation(userId: 2){ id } }')['startConversation']
        self.assertEqual(existing['id'], 1)
        created = self.data('mutation{ startConversation(userId: 3){ id } }')['startConversation']
        thread_id = created['id']
        self.assertEqual(self.data('mutation{ startConversation(userId: 3){ id } }')['startConversation']['id'], thread_id)
        listed = {t['id'] for t in self.data('{ conversations { id } }')['conversations']}
        self.assertEqual(listed, {1, thread_id})
        self.assertEqual(self.data(f'{{ conversation(id: {thread_id}){{ messages {{ body }} }} }}')['conversation']['messages'], [])
        reply = self.data('mutation($id:Int!,$b:String!){ sendMessage(conversationId: $id, body: $b){ messages { body } } }',
                          {'id': thread_id, 'b': 'Hello!'})
        self.assertEqual(reply['sendMessage']['messages'][0]['body'], 'Hello!')
        with self.client.session_transaction() as session:
            session['user_id'] = 3
        self.assertIn(thread_id, [t['id'] for t in self.data('{ conversations { id } }')['conversations']])

    def test_validation_and_auth(self):
        self.assertIn('errors', self.gql('mutation{ startConversation(userId: 1){ id } }').json)  # self
        self.assertIn('errors', self.gql('mutation{ startConversation(userId: 999){ id } }').json)  # missing
        self.assertIn('errors', self.gql('mutation($b:String!){ createPost(body: $b){ id } }', {'b': ' '}).json)
        guest = self.app.test_client()
        guest.get('/login')
        with guest.session_transaction() as session:
            csrf = session['csrf']
        self.assertEqual(guest.post('/api/graphql', json={'query': '{ feed { id } }'}, headers={'X-CSRF-Token': csrf}).status_code, 401)


if __name__ == '__main__':
    unittest.main()
