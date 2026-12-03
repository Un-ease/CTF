"""Lab-only helpers: a tiny TOTP implementation and a deliberately insecure
GraphQL API. Teaching code — do not reuse as a production auth or API layer."""
import base64
import hashlib
import hmac
import secrets
import struct
import time

from lab import award


# --- TOTP (RFC 6238), standard library only -------------------------------

def new_totp_secret():
    # 20 random bytes, base32 without padding — the usual authenticator format.
    return base64.b32encode(secrets.token_bytes(20)).decode('ascii').rstrip('=')


def totp_code(secret, at=None, step=30, digits=6):
    key = base64.b32decode(secret + '=' * (-len(secret) % 8), casefold=True)
    counter = int((at if at is not None else time.time()) // step)
    digest = hmac.new(key, struct.pack('>Q', counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    value = struct.unpack('>I', digest[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(value % (10 ** digits)).zfill(digits)


def totp_valid(secret, code, at=None, window=1, step=30):
    if not isinstance(code, str) or not code.isdigit():
        return False
    now = at if at is not None else time.time()
    for drift in range(-window, window + 1):
        if hmac.compare_digest(totp_code(secret, now + drift * step, step), code):
            return True
    return False


# --- Minimal GraphQL document parser ---------------------------------------
# Supports a single query/mutation operation, field arguments (int, string,
# bool, null, enum), nested selection sets, and __schema/__type introspection.
# It is intentionally lenient; it is not a spec-complete implementation.

class GraphQLError(Exception):
    pass


def _tokenize(text):
    tokens, i, n = [], 0, len(text)
    punct = set('{}()[]:!$=')
    while i < n:
        char = text[i]
        if char in ' \t\r\n,':
            i += 1
        elif char == '#':
            while i < n and text[i] != '\n':
                i += 1
        elif char == '"':
            i += 1
            start = i
            while i < n and text[i] != '"':
                i += 1
            tokens.append(('str', text[start:i]))
            i += 1
        elif char in punct:
            tokens.append(('punct', char))
            i += 1
        elif char.isdigit() or (char == '-' and i + 1 < n and text[i + 1].isdigit()):
            start = i
            i += 1
            while i < n and (text[i].isdigit() or text[i] == '.'):
                i += 1
            tokens.append(('num', text[start:i]))
        elif char.isalpha() or char == '_':
            start = i
            while i < n and (text[i].isalnum() or text[i] == '_'):
                i += 1
            tokens.append(('name', text[start:i]))
        else:
            raise GraphQLError(f'Unexpected character {char!r} in query.')
    return tokens


class _Parser:
    def __init__(self, tokens):
        self.tokens = tokens
        self.pos = 0

    def peek(self):
        return self.tokens[self.pos] if self.pos < len(self.tokens) else (None, None)

    def take(self):
        token = self.peek()
        self.pos += 1
        return token

    def expect(self, value):
        kind, text = self.take()
        if text != value:
            raise GraphQLError(f'Expected {value!r}, found {text!r}.')

    def parse_document(self):
        kind, text = self.peek()
        operation = 'query'
        if kind == 'name' and text in ('query', 'mutation', 'subscription'):
            operation = self.take()[1]
            if self.peek()[0] == 'name':  # operation name
                self.take()
            if self.peek()[1] == '(':  # variable definitions — skipped
                depth = 0
                while True:
                    _, t = self.take()
                    if t == '(':
                        depth += 1
                    elif t == ')':
                        depth -= 1
                        if depth == 0:
                            break
                    elif t is None:
                        raise GraphQLError('Unterminated variable list.')
        return operation, self.parse_selection_set()

    def parse_selection_set(self):
        self.expect('{')
        fields = []
        while self.peek()[1] != '}':
            if self.peek()[0] is None:
                raise GraphQLError('Unterminated selection set.')
            fields.append(self.parse_field())
        self.expect('}')
        return fields

    def parse_field(self):
        name = self.take()[1]
        alias = name
        if self.peek()[1] == ':':
            self.take()
            name = self.take()[1]
        args = {}
        if self.peek()[1] == '(':
            args = self.parse_arguments()
        selection = None
        if self.peek()[1] == '{':
            selection = self.parse_selection_set()
        return {'alias': alias, 'name': name, 'args': args, 'selection': selection}

    def parse_arguments(self):
        self.expect('(')
        args = {}
        while self.peek()[1] != ')':
            key = self.take()[1]
            self.expect(':')
            args[key] = self.parse_value()
        self.expect(')')
        return args

    def parse_value(self):
        kind, text = self.take()
        if kind == 'str':
            return text
        if kind == 'num':
            return float(text) if '.' in text else int(text)
        if kind == 'name':
            if text == 'true':
                return True
            if text == 'false':
                return False
            if text == 'null':
                return None
            return text  # enum / unquoted
        if text == '$':  # variable reference, bound from the request's variables
            return VarRef(self.take()[1])
        raise GraphQLError(f'Unexpected value {text!r}.')


class VarRef:
    __slots__ = ('name',)

    def __init__(self, name):
        self.name = name


def parse(document):
    return _Parser(_tokenize(document)).parse_document()


def _bind(selections, variables):
    for field in selections:
        for key, value in list(field['args'].items()):
            if isinstance(value, VarRef):
                field['args'][key] = variables.get(value.name)
        if field['selection']:
            _bind(field['selection'], variables)




# --- Schema + resolvers ----------------------------------------------------
# The user/users/updateUser resolvers and introspection are insecure on purpose
# (API-01/02/03), as is export (BAC-07). Every other resolver enforces the same
# authorization as the former REST layer — that is the secure baseline.

USER_FIELDS = {
    'id': 'Int', 'username': 'String', 'name': 'String', 'bio': 'String',
    'location': 'String', 'color': 'String', 'role': 'String',
    # LAB API-01: private fields are enumerable through introspection.
    'email': 'String', 'totpSecret': 'String', 'twofaEnabled': 'Boolean',
    'passwordHash': 'String',
}
PRIVATE_FIELDS = {'email', 'totpSecret', 'twofaEnabled', 'passwordHash'}

POST_FIELDS = ['id', 'body', 'visibility', 'art', 'createdAt', 'userId',
               'name', 'username', 'color', 'likeCount', 'commentCount', 'liked', 'saved']
COMMENT_FIELDS = ['body', 'userId', 'name', 'username']
CONVERSATION_FIELDS = ['id', 'subject', 'preview']
MESSAGE_FIELDS = ['id', 'body', 'senderId', 'name', 'username']
REPORT_FIELDS = ['id', 'postId', 'reason', 'status']


def _object_type(name, fields):
    return {'name': name, 'kind': 'OBJECT',
            'fields': [{'name': key, 'type': {'name': 'String'}} for key in fields]}


SCHEMA_TYPES = [
    {'name': 'User', 'kind': 'OBJECT',
     'fields': [{'name': key, 'type': {'name': value}} for key, value in USER_FIELDS.items()]},
    _object_type('Post', POST_FIELDS),
    _object_type('Comment', COMMENT_FIELDS),
    _object_type('Conversation', CONVERSATION_FIELDS),
    _object_type('Message', MESSAGE_FIELDS),
    _object_type('Report', REPORT_FIELDS),
    {'name': 'Query', 'kind': 'OBJECT', 'fields': [{'name': n, 'type': {'name': t}} for n, t in [
        ('me', 'User'), ('user', 'User'), ('users', 'User'), ('export', 'Export'),
        ('feed', 'Post'), ('post', 'Post'), ('userPosts', 'Post'), ('comments', 'Comment'),
        ('conversations', 'Conversation'), ('conversation', 'Thread'), ('staffReports', 'Report')]]},
    {'name': 'Mutation', 'kind': 'OBJECT', 'fields': [{'name': n, 'type': {'name': 'String'}} for n in [
        'updateUser', 'createPost', 'deletePost', 'toggleReaction', 'addComment',
        'startConversation', 'sendMessage', 'resolveReport']]},
]


def _user_object(row):
    return {
        'id': row['id'], 'username': row['username'], 'name': row['name'],
        'bio': row['bio'], 'location': row['location'], 'color': row['color'],
        'role': row['role'], 'email': row['email'],
        'totpSecret': row['totp_secret'], 'twofaEnabled': bool(row['twofa_enabled']),
        'passwordHash': row['password'],
    }


def _schema_object():
    return {'types': SCHEMA_TYPES, 'queryType': {'name': 'Query'}, 'mutationType': {'name': 'Mutation'}}


def _project(value, selection):
    if value is None:
        return None
    if isinstance(value, list):
        return [_project(item, selection) for item in value]
    if selection is None:
        return value
    if not isinstance(value, dict):
        return value
    result = {}
    for field in selection:
        name = field['name']
        if name == '__typename':
            result[field['alias']] = value.get('__typename', 'Object')
            continue
        result[field['alias']] = _project(value.get(name), field['selection'])
    return result


def _selected_names(field):
    return {child['name'] for child in (field['selection'] or [])}


def _require_selection(field, type_name):
    if field['selection'] is None:
        raise GraphQLError(f'{field["name"]} requires a selection set.')


def _valid_email(email):
    if not isinstance(email, str) or not 1 <= len(email) <= 180 or email.count('@') != 1:
        return False
    local, domain = email.split('@')
    return bool(local and domain) and not any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in email)


def _visible(post_row, me):
    return post_row['visibility'] == 'public' or post_row['user_id'] == me['id']


def _post_object(db, me, row):
    return {
        'id': row['id'], 'body': row['body'], 'visibility': row['visibility'],
        'art': row['art'], 'createdAt': row['created_at'], 'userId': row['user_id'],
        'name': row['name'], 'username': row['username'], 'color': row['color'],
        'likeCount': db.execute('SELECT count(*) FROM likes WHERE post_id=?', (row['id'],)).fetchone()[0],
        'commentCount': db.execute('SELECT count(*) FROM comments WHERE post_id=?', (row['id'],)).fetchone()[0],
        'liked': bool(db.execute('SELECT 1 FROM likes WHERE post_id=? AND user_id=?', (row['id'], me['id'])).fetchone()),
        'saved': bool(db.execute('SELECT 1 FROM saves WHERE post_id=? AND user_id=?', (row['id'], me['id'])).fetchone()),
    }


def _post_rows(db, where, params=()):
    return db.execute(f'''SELECT p.*, u.name, u.username, u.color FROM posts p
        JOIN users u ON u.id=p.user_id WHERE {where} ORDER BY p.id DESC''', params).fetchall()


def _text(args, key, limit):
    value = args.get(key, '')
    if not isinstance(value, str) or len(value.strip()) > limit:
        raise GraphQLError(f'{key} must be text of at most {limit} characters.')
    return value.strip()


# --- Query resolvers -------------------------------------------------------

def _q_me(field, db, me):
    _require_selection(field, 'User')
    return _project(_user_object(me), field['selection'])


def _q_user(field, db, me):
    user_id = field['args'].get('id')
    if not isinstance(user_id, int):
        raise GraphQLError('user(id:) requires an integer id.')
    row = db.execute('SELECT * FROM users WHERE id=?', (user_id,)).fetchone()
    if row is None:
        raise GraphQLError('No such user.')
    _require_selection(field, 'User')
    # LAB API-02: no object/field-level authorization on another account.
    if user_id != me['id'] and me['role'] != 'admin' and (_selected_names(field) & PRIVATE_FIELDS):
        award('API-02')
    return _project(_user_object(row), field['selection'])


def _q_users(field, db, me):
    _require_selection(field, 'User')
    query = field['args'].get('q')
    if isinstance(query, str):
        rows = db.execute('SELECT * FROM users WHERE name LIKE ? OR username LIKE ? ORDER BY id LIMIT 50',
                          (f'%{query}%', f'%{query}%')).fetchall()
    else:
        rows = db.execute('SELECT * FROM users ORDER BY id').fetchall()
    # LAB API-02: the collection is an alternate path to the same private fields.
    if me['role'] != 'admin' and any(r['id'] != me['id'] for r in rows) and (_selected_names(field) & PRIVATE_FIELDS):
        award('API-02')
    return _project([_user_object(r) for r in rows], field['selection'])


def _q_export(field, db, me):
    user_id = field['args'].get('id')
    if not isinstance(user_id, int):
        raise GraphQLError('export(id:) requires an integer id.')
    user = db.execute('SELECT * FROM users WHERE id=?', (user_id,)).fetchone()
    if user is None:
        raise GraphQLError('No such user.')
    # LAB BAC-07: a full account export with no ownership check.
    if user_id != me['id'] and me['role'] != 'admin':
        award('BAC-07')
    posts = db.execute('SELECT id, body, visibility, created_at FROM posts WHERE user_id=?', (user_id,)).fetchall()
    messages = db.execute('SELECT conversation_id, body, created_at FROM messages WHERE sender_id=?', (user_id,)).fetchall()
    value = {
        'account': {key: user[key] for key in ('id', 'username', 'name', 'email', 'bio', 'location', 'role')},
        'posts': [{'id': r['id'], 'body': r['body'], 'visibility': r['visibility'], 'createdAt': r['created_at']} for r in posts],
        'messages': [{'conversationId': r['conversation_id'], 'body': r['body'], 'createdAt': r['created_at']} for r in messages],
    }
    return _project(value, field['selection'])


def _q_feed(field, db, me):
    _require_selection(field, 'Post')
    tab = field['args'].get('tab')
    if tab == 'saved':
        rows = _post_rows(db, "(p.visibility='public' OR p.user_id=?) AND EXISTS(SELECT 1 FROM saves WHERE post_id=p.id AND user_id=?)", (me['id'], me['id']))
    else:
        rows = _post_rows(db, "p.visibility='public'")
    return _project([_post_object(db, me, r) for r in rows], field['selection'])


def _q_user_posts(field, db, me):
    _require_selection(field, 'Post')
    user_id = field['args'].get('id')
    if not isinstance(user_id, int):
        raise GraphQLError('userPosts(id:) requires an integer id.')
    rows = _post_rows(db, "p.user_id=? AND (p.visibility='public' OR p.user_id=?)", (user_id, me['id']))
    return _project([_post_object(db, me, r) for r in rows], field['selection'])


def _q_post(field, db, me):
    _require_selection(field, 'Post')
    post_id = field['args'].get('id')
    if not isinstance(post_id, int):
        raise GraphQLError('post(id:) requires an integer id.')
    rows = _post_rows(db, 'p.id=?', (post_id,))
    # Secure baseline (was BAC-01): visibility enforced on direct reads.
    if not rows or not _visible(rows[0], me):
        raise GraphQLError('No such post.')
    return _project(_post_object(db, me, rows[0]), field['selection'])


def _q_comments(field, db, me):
    _require_selection(field, 'Comment')
    post_id = field['args'].get('postId')
    if not isinstance(post_id, int):
        raise GraphQLError('comments(postId:) requires an integer id.')
    post = db.execute('SELECT * FROM posts WHERE id=?', (post_id,)).fetchone()
    if post is None or not _visible(post, me):
        raise GraphQLError('No such post.')
    return _project(_comment_list(db, post_id), field['selection'])


def _comment_list(db, post_id):
    rows = db.execute('SELECT c.body, c.user_id, u.name, u.username FROM comments c JOIN users u ON u.id=c.user_id WHERE post_id=? ORDER BY c.id', (post_id,)).fetchall()
    return [{'body': r['body'], 'userId': r['user_id'], 'name': r['name'], 'username': r['username']} for r in rows]


def _q_conversations(field, db, me):
    _require_selection(field, 'Conversation')
    rows = db.execute('''SELECT c.*, (SELECT body FROM messages WHERE conversation_id=c.id ORDER BY id DESC LIMIT 1) AS preview
        FROM conversations c JOIN participants p ON c.id=p.conversation_id WHERE p.user_id=? ORDER BY c.id DESC''', (me['id'],)).fetchall()
    return _project([{'id': r['id'], 'subject': r['subject'], 'preview': r['preview']} for r in rows], field['selection'])


def _q_conversation(field, db, me):
    _require_selection(field, 'Thread')
    conversation_id = field['args'].get('id')
    if not isinstance(conversation_id, int):
        raise GraphQLError('conversation(id:) requires an integer id.')
    thread = db.execute('SELECT * FROM conversations WHERE id=?', (conversation_id,)).fetchone()
    if thread is None:
        raise GraphQLError('No such conversation.')
    # Secure baseline (was BAC-05): membership required for reads.
    if not db.execute('SELECT 1 FROM participants WHERE conversation_id=? AND user_id=?', (conversation_id, me['id'])).fetchone():
        raise GraphQLError('You are not in this conversation.')
    return _project(_thread_object(db, thread), field['selection'])


def _thread_object(db, thread):
    rows = db.execute('SELECT m.*, u.name, u.username FROM messages m JOIN users u ON u.id=m.sender_id WHERE conversation_id=? ORDER BY m.id', (thread['id'],)).fetchall()
    return {'id': thread['id'], 'subject': thread['subject'],
            'messages': [{'id': r['id'], 'body': r['body'], 'senderId': r['sender_id'], 'name': r['name'], 'username': r['username']} for r in rows]}


def _q_staff_reports(field, db, me):
    _require_selection(field, 'Report')
    if me['role'] != 'admin':
        raise GraphQLError('Staff only.')
    rows = db.execute('SELECT * FROM reports').fetchall()
    return _project([{'id': r['id'], 'postId': r['post_id'], 'reason': r['reason'], 'status': r['status']} for r in rows], field['selection'])


# --- Mutation resolvers ----------------------------------------------------

def _m_update_user(field, db, me):
    user_id = field['args'].get('id')
    if not isinstance(user_id, int):
        raise GraphQLError('updateUser(id:) requires an integer id.')
    row = db.execute('SELECT * FROM users WHERE id=?', (user_id,)).fetchone()
    if row is None:
        raise GraphQLError('No such user.')
    limits = {'name': 80, 'bio': 500, 'location': 100, 'email': 180, 'role': 500}
    updates = {key: _text(field['args'], key, limits[key]) for key in limits if key in field['args']}
    if 'name' in updates and not updates['name']:
        raise GraphQLError('Your name cannot be blank.')
    if 'email' in updates:
        updates['email'] = updates['email'].lower()
        if not _valid_email(updates['email']):
            raise GraphQLError('Enter an email address.')
        if db.execute('SELECT id FROM users WHERE email=? COLLATE NOCASE AND id!=?', (updates['email'], user_id)).fetchone():
            raise GraphQLError('That email is already in use.')
    if 'role' in updates and updates['role'] not in {'member', 'admin'}:
        raise GraphQLError('Choose a member or admin role.')
    changed = {key for key in updates if updates[key] != row[key]}
    if updates:
        assignments = ', '.join(f'{key}=?' for key in updates)
        db.execute(f'UPDATE users SET {assignments} WHERE id=?', (*updates.values(), user_id))
        db.commit()
    # LAB API-03: no ownership or field-level authorization on the mutation.
    if changed and me['role'] != 'admin' and (updates.get('role') == 'admin' or user_id != me['id']):
        award('API-03')
    fresh = db.execute('SELECT * FROM users WHERE id=?', (user_id,)).fetchone()
    if field['selection'] is None:
        return {'id': user_id}
    return _project(_user_object(fresh), field['selection'])


def _m_create_post(field, db, me):
    body = _text(field['args'], 'body', 2000)
    visibility = field['args'].get('visibility', 'public')
    if not body or visibility not in {'public', 'circle', 'private'}:
        raise GraphQLError('Write a post of 1–2000 characters and choose an audience.')
    cursor = db.execute('INSERT INTO posts (user_id,body,visibility) VALUES (?,?,?)', (me['id'], body, visibility))
    db.commit()
    rows = _post_rows(db, 'p.id=?', (cursor.lastrowid,))
    return _project(_post_object(db, me, rows[0]), field['selection'])


def _m_delete_post(field, db, me):
    post_id = field['args'].get('id')
    if not isinstance(post_id, int):
        raise GraphQLError('deletePost(id:) requires an integer id.')
    post = db.execute('SELECT * FROM posts WHERE id=?', (post_id,)).fetchone()
    if post is None:
        raise GraphQLError('No such post.')
    # Secure baseline (was BAC-04): author or admin only.
    if post['user_id'] != me['id'] and me['role'] != 'admin':
        raise GraphQLError('That is not your post to delete.')
    for table in ('likes', 'saves', 'comments', 'reports'):
        db.execute(f'DELETE FROM {table} WHERE post_id=?', (post_id,))
    db.execute('DELETE FROM posts WHERE id=?', (post_id,))
    db.commit()
    return _project({'id': post['id'], 'userId': post['user_id']}, field['selection'])


def _m_toggle_reaction(field, db, me):
    post_id = field['args'].get('postId')
    action = field['args'].get('action')
    if not isinstance(post_id, int) or action not in {'like', 'save'}:
        raise GraphQLError('toggleReaction needs a postId and a like/save action.')
    post = db.execute('SELECT * FROM posts WHERE id=?', (post_id,)).fetchone()
    if post is None or not _visible(post, me):
        raise GraphQLError('No such post.')
    table = {'like': 'likes', 'save': 'saves'}[action]
    exists = db.execute(f'SELECT 1 FROM {table} WHERE user_id=? AND post_id=?', (me['id'], post_id)).fetchone()
    if exists:
        db.execute(f'DELETE FROM {table} WHERE user_id=? AND post_id=?', (me['id'], post_id))
    else:
        db.execute(f'INSERT INTO {table} VALUES (?,?)', (me['id'], post_id))
    db.commit()
    count = db.execute(f'SELECT count(*) FROM {table} WHERE post_id=?', (post_id,)).fetchone()[0]
    return _project({'active': not bool(exists), 'count': count}, field['selection'])


def _m_add_comment(field, db, me):
    post_id = field['args'].get('postId')
    if not isinstance(post_id, int):
        raise GraphQLError('addComment(postId:) requires an integer id.')
    post = db.execute('SELECT * FROM posts WHERE id=?', (post_id,)).fetchone()
    if post is None or not _visible(post, me):
        raise GraphQLError('No such post.')
    body = _text(field['args'], 'body', 1000)
    if not body:
        raise GraphQLError('Write a comment of 1–1000 characters.')
    db.execute('INSERT INTO comments (user_id,post_id,body) VALUES (?,?,?)', (me['id'], post_id, body))
    db.commit()
    return _project(_comment_list(db, post_id), field['selection'])


def _m_start_conversation(field, db, me):
    user_id = field['args'].get('userId')
    if not isinstance(user_id, int) or user_id == me['id']:
        raise GraphQLError('Choose another neighbor.')
    user = db.execute('SELECT * FROM users WHERE id=?', (user_id,)).fetchone()
    if user is None:
        raise GraphQLError('No such user.')
    existing = db.execute('''SELECT c.id FROM conversations c
        WHERE EXISTS(SELECT 1 FROM participants WHERE conversation_id=c.id AND user_id=?)
        AND EXISTS(SELECT 1 FROM participants WHERE conversation_id=c.id AND user_id=?)
        AND (SELECT count(*) FROM participants WHERE conversation_id=c.id)=2 LIMIT 1''', (me['id'], user_id)).fetchone()
    if existing:
        return _project({'id': existing['id']}, field['selection'])
    cursor = db.execute('INSERT INTO conversations (subject) VALUES (?)', (f"@{me['username']} and @{user['username']}",))
    conversation_id = cursor.lastrowid
    db.executemany('INSERT INTO participants (conversation_id,user_id) VALUES (?,?)', [(conversation_id, me['id']), (conversation_id, user_id)])
    db.commit()
    return _project({'id': conversation_id}, field['selection'])


def _m_send_message(field, db, me):
    conversation_id = field['args'].get('conversationId')
    if not isinstance(conversation_id, int):
        raise GraphQLError('sendMessage(conversationId:) requires an integer id.')
    thread = db.execute('SELECT * FROM conversations WHERE id=?', (conversation_id,)).fetchone()
    if thread is None:
        raise GraphQLError('No such conversation.')
    # Secure baseline (was BAC-05): only participants may post.
    if not db.execute('SELECT 1 FROM participants WHERE conversation_id=? AND user_id=?', (conversation_id, me['id'])).fetchone():
        raise GraphQLError('You are not in this conversation.')
    body = _text(field['args'], 'body', 2000)
    if not body:
        raise GraphQLError('Write a message of 1–2000 characters.')
    db.execute('INSERT INTO messages (conversation_id,sender_id,body) VALUES (?,?,?)', (conversation_id, me['id'], body))
    db.commit()
    return _project(_thread_object(db, thread), field['selection'])


def _m_resolve_report(field, db, me):
    report_id = field['args'].get('id')
    if not isinstance(report_id, int):
        raise GraphQLError('resolveReport(id:) requires an integer id.')
    if me['role'] != 'admin':
        raise GraphQLError('Staff only.')
    report = db.execute('SELECT * FROM reports WHERE id=?', (report_id,)).fetchone()
    if report is None:
        raise GraphQLError('No such report.')
    db.execute("UPDATE reports SET status='resolved' WHERE id=?", (report_id,))
    db.commit()
    return _project({'id': report_id, 'ok': True}, field['selection'])


QUERY_RESOLVERS = {
    'me': _q_me, 'user': _q_user, 'users': _q_users, 'export': _q_export,
    'feed': _q_feed, 'post': _q_post, 'userPosts': _q_user_posts, 'comments': _q_comments,
    'conversations': _q_conversations, 'conversation': _q_conversation, 'staffReports': _q_staff_reports,
}
MUTATION_RESOLVERS = {
    'updateUser': _m_update_user, 'createPost': _m_create_post, 'deletePost': _m_delete_post,
    'toggleReaction': _m_toggle_reaction, 'addComment': _m_add_comment,
    'startConversation': _m_start_conversation, 'sendMessage': _m_send_message,
    'resolveReport': _m_resolve_report,
}


def _resolve_root(field, operation, db, me):
    name = field['name']
    if name in ('__schema', '__type'):
        if name == '__type':
            match = next((t for t in SCHEMA_TYPES if t['name'] == field['args'].get('name')), None)
            if match is not None:
                award('API-01')
            return _project(match, field['selection'])
        award('API-01')
        return _project(_schema_object(), field['selection'])
    resolvers = MUTATION_RESOLVERS if operation == 'mutation' else QUERY_RESOLVERS
    if name not in resolvers:
        raise GraphQLError(f'Unknown {operation} field {name!r}.')
    return resolvers[name](field, db, me)


def execute(document, db, me, variables=None):
    """Return a GraphQL-shaped {'data': ...} / {'errors': [...]} payload.

    The user/users/updateUser resolvers and introspection are intentionally
    unauthorized (API-01/02/03); export is intentionally unauthorized (BAC-07).
    Every other resolver enforces the secure baseline.
    """
    try:
        operation, selections = parse(document)
        _bind(selections, variables or {})
    except GraphQLError as error:
        return {'errors': [{'message': str(error)}]}
    data, errors = {}, []
    for field in selections:
        try:
            data[field['alias']] = _resolve_root(field, operation, db, me)
        except GraphQLError as error:
            errors.append({'message': str(error)})
            data[field['alias']] = None
    result = {'data': data}
    if errors:
        result['errors'] = errors
    return result
