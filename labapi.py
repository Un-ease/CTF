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
        if text == '$':  # variable reference — unsupported, treat as null
            self.take()
            return None
        raise GraphQLError(f'Unexpected value {text!r}.')


def parse(document):
    return _Parser(_tokenize(document)).parse_document()


# --- Schema + resolvers (insecure on purpose) ------------------------------

USER_FIELDS = {
    'id': 'Int', 'username': 'String', 'name': 'String', 'bio': 'String',
    'location': 'String', 'color': 'String', 'role': 'String',
    # LAB API-01: private fields are enumerable through introspection.
    'email': 'String', 'totpSecret': 'String', 'twofaEnabled': 'Boolean',
    'passwordHash': 'String',
}
PRIVATE_FIELDS = {'email', 'totpSecret', 'twofaEnabled', 'passwordHash'}

SCHEMA_TYPES = [
    {'name': 'User', 'kind': 'OBJECT',
     'fields': [{'name': key, 'type': {'name': value}} for key, value in USER_FIELDS.items()]},
    {'name': 'Query', 'kind': 'OBJECT', 'fields': [
        {'name': 'me', 'type': {'name': 'User'}},
        {'name': 'user', 'type': {'name': 'User'}},
        {'name': 'users', 'type': {'name': 'User'}},
    ]},
    {'name': 'Mutation', 'kind': 'OBJECT', 'fields': [
        {'name': 'updateUser', 'type': {'name': 'User'}},
    ]},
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
    return {
        'types': SCHEMA_TYPES,
        'queryType': {'name': 'Query'},
        'mutationType': {'name': 'Mutation'},
    }


def _project(value, selection):
    if value is None:
        return None
    if isinstance(value, list):
        return [_project(item, selection) for item in value]
    if selection is None:
        return value  # scalar, or (leniently) a whole object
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


def execute(document, db, me):
    """Return a GraphQL-shaped {'data': ...} / {'errors': [...]} payload.

    No field-level or object-level authorization is enforced — that is the
    lesson (API-01 / API-02 / API-03).
    """
    try:
        operation, selections = parse(document)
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


def _selected_names(field):
    return {child['name'] for child in (field['selection'] or [])}


def _resolve_root(field, operation, db, me):
    name = field['name']
    if name in ('__schema', '__type'):
        if name == '__type':
            wanted = field['args'].get('name')
            match = next((t for t in SCHEMA_TYPES if t['name'] == wanted), None)
            if match is not None:
                award('API-01')
            return _project(match, field['selection'])
        award('API-01')
        return _project(_schema_object(), field['selection'])

    if operation == 'mutation':
        if name != 'updateUser':
            raise GraphQLError(f'Unknown mutation {name!r}.')
        return _resolve_update_user(field, db, me)

    if name == 'me':
        if field['selection'] is None:
            raise GraphQLError('me requires a selection set.')
        return _project(_user_object(me), field['selection'])
    if name == 'users':
        if field['selection'] is None:
            raise GraphQLError('users requires a selection set.')
        rows = db.execute('SELECT * FROM users ORDER BY id').fetchall()
        # LAB API-02: the collection also exposes other members' private
        # fields; it must award the same flag as user(id:).
        if me['role'] != 'admin' and any(r['id'] != me['id'] for r in rows) and (_selected_names(field) & PRIVATE_FIELDS):
            award('API-02')
        return _project([_user_object(r) for r in rows], field['selection'])
    if name == 'user':
        return _resolve_user(field, db, me)
    raise GraphQLError(f'Unknown field {name!r} on Query.')


def _resolve_user(field, db, me):
    user_id = field['args'].get('id')
    if not isinstance(user_id, int):
        raise GraphQLError('user(id:) requires an integer id.')
    row = db.execute('SELECT * FROM users WHERE id=?', (user_id,)).fetchone()
    if row is None:
        raise GraphQLError('No such user.')
    if field['selection'] is None:
        raise GraphQLError('user requires a selection set.')
    # LAB API-02: any signed-in member can read another account's private
    # fields through this resolver; REST hides them, GraphQL does not.
    if user_id != me['id'] and me['role'] != 'admin' and (_selected_names(field) & PRIVATE_FIELDS):
        award('API-02')
    return _project(_user_object(row), field['selection'])


def _resolve_update_user(field, db, me):
    user_id = field['args'].get('id')
    if not isinstance(user_id, int):
        raise GraphQLError('updateUser(id:) requires an integer id.')
    row = db.execute('SELECT * FROM users WHERE id=?', (user_id,)).fetchone()
    if row is None:
        raise GraphQLError('No such user.')
    columns = {'name': 'name', 'bio': 'bio', 'location': 'location', 'role': 'role'}
    updates = {columns[key]: field['args'][key] for key in columns if key in field['args']}
    changed = {key for key, value in updates.items() if value != row[key]}
    if updates:
        assignments = ', '.join(f'{key}=?' for key in updates)
        db.execute(f'UPDATE users SET {assignments} WHERE id=?', (*updates.values(), user_id))
        db.commit()
    # LAB API-03: no ownership or field-level authorization on the mutation.
    if changed and me['role'] != 'admin':
        if updates.get('role') == 'admin' or user_id != me['id']:
            award('API-03')
    fresh = db.execute('SELECT * FROM users WHERE id=?', (user_id,)).fetchone()
    return _project(_user_object(fresh), field['selection'])
