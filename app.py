"""Common — an intentionally imperfect teaching application. See instructor/guide.md.

v2: the original nine flaws (INFO-01..03, BAC-01..06) are now fixed and serve as
the secure baseline. The live exercises are broken authentication / 2FA, a new
object-level authorization flaw (account export), and an insecure GraphQL API.
"""
import functools
import hmac
import os
import secrets
import sqlite3
from pathlib import Path

import click
from flask import Flask, abort, g, jsonify, redirect, render_template, request, session, url_for
from werkzeug.exceptions import HTTPException
from werkzeug.security import check_password_hash, generate_password_hash

from db import close_db, get_db, migrate, seed
from lab import award, flag_response
from labapi import execute as graphql_execute, new_totp_secret, totp_valid

ROOT = Path(__file__).parent

# Endpoints reachable while a login is still pending its second factor. Any
# other authenticated endpoint reached in that state is the AUTH-01 bypass.
TWOFA_GATE_EXEMPT = {'login_verify', 'verify_2fa', 'logout', 'static',
                      'login', 'signup', 'forgot', 'password_forgot',
                      'password_reset', 'robots', 'health'}


def create_app(config=None):
    app = Flask(__name__, instance_relative_config=True)
    app.config.from_mapping(
        SECRET_KEY=os.environ.get('SECRET_KEY', 'common-local-development-signing-key'),
        DATABASE=os.environ.get('DATABASE', str(ROOT / 'instance' / 'common.sqlite3')),
        MAX_CONTENT_LENGTH=64 * 1024,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE='Lax',
    )
    if config:
        app.config.update(config)
    if not Path(app.config['DATABASE']).exists():
        seed(app.config['DATABASE'])
    else:
        migrate(app.config['DATABASE'])
    app.teardown_appcontext(close_db)

    def login_required(view):
        @functools.wraps(view)
        def wrapped(*args, **kwargs):
            if g.user is None:
                if request.path.startswith('/api/'):
                    abort(401)
                return redirect(url_for('login'))
            return view(*args, **kwargs)
        return wrapped

    def admin_required(view):
        @functools.wraps(view)
        def wrapped(*args, **kwargs):
            if g.user is None:
                if request.path.startswith('/api/'):
                    abort(401)
                return redirect(url_for('login'))
            if g.user['role'] != 'admin':
                abort(403)
            return view(*args, **kwargs)
        return wrapped

    @app.before_request
    def load_user():
        g.user = None
        csrf = session.get('csrf')
        if not isinstance(csrf, str) or not 1 <= len(csrf) <= 256:
            session['csrf'] = secrets.token_hex(24)
        user_id = session.get('user_id')
        if type(user_id) is int and user_id > 0:
            g.user = get_db().execute('SELECT * FROM users WHERE id=?', (user_id,)).fetchone()
        if g.user is None:
            session.pop('user_id', None)
            session.pop('twofa_pending', None)
        if request.method in {'POST', 'PATCH', 'DELETE', 'PUT'}:
            token = request.headers.get('X-CSRF-Token') or request.form.get('csrf', '')
            if not hmac.compare_digest(token.encode('utf-8'), session['csrf'].encode('utf-8')):
                abort(400, 'Your session changed. Refresh the page and try again.')

    @app.context_processor
    def template_context():
        return {'me': g.user, 'csrf': session['csrf'], 'lab_flags': g.get('lab_flags', [])}

    @app.after_request
    def response_headers(response):
        # LAB AUTH-01: pending 2FA still permits protected resources. Score
        # only a successful response, not a denied or missing endpoint.
        if (g.user is not None and session.get('twofa_pending')
                and request.endpoint is not None
                and request.endpoint not in TWOFA_GATE_EXEMPT
                and 200 <= response.status_code < 300):
            award('AUTH-01')
            if response.mimetype == 'text/html':
                # HTML was rendered before this outcome was known. Update the
                # existing discovery notice without changing the response body.
                empty = render_template('_lab_flags.html', lab_flags=[])
                found = render_template('_lab_flags.html', lab_flags=g.get('lab_flags', []))
                response.set_data(response.get_data(as_text=True).replace(empty, found, 1))
        response.headers['X-Content-Type-Options'] = 'nosniff'
        response.headers['X-Frame-Options'] = 'SAMEORIGIN'
        response.headers['X-Powered-By'] = 'Common/0.9.0 (Flask; SQLite)'
        response.headers['Cache-Control'] = 'no-store'
        return flag_response(response)

    def json_object():
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            abort(400, 'Send a JSON object.')
        return data

    def text_value(data, key, limit):
        value = data.get(key, '')
        if not isinstance(value, str) or len(value.strip()) > limit:
            abort(400, f'{key.capitalize()} must be text of at most {limit} characters.')
        return value.strip()

    def valid_email(email):
        if not 1 <= len(email) <= 180 or email.count('@') != 1:
            return False
        local, domain = email.split('@')
        return bool(local and domain) and not any(char.isspace() or ord(char) < 32 or ord(char) == 127 for char in email)

    def public_user(user):
        return {key: user[key] for key in ('id', 'username', 'name', 'bio', 'location', 'color', 'role')}

    def is_visible(post):
        return post['visibility'] == 'public' or post['user_id'] == g.user['id']

    def post_query(where='1=1', params=()):
        return get_db().execute(f'''SELECT p.*, u.name, u.username, u.color,
            (SELECT count(*) FROM likes WHERE post_id=p.id) AS like_count,
            (SELECT count(*) FROM comments WHERE post_id=p.id) AS comment_count,
            EXISTS(SELECT 1 FROM likes WHERE post_id=p.id AND user_id=?) AS liked,
            EXISTS(SELECT 1 FROM saves WHERE post_id=p.id AND user_id=?) AS saved
            FROM posts p JOIN users u ON u.id=p.user_id WHERE {where} ORDER BY p.id DESC''',
            (g.user['id'], g.user['id'], *params)).fetchall()

    # --- Authentication --------------------------------------------------

    @app.route('/login', methods=['GET', 'POST'])
    def login():
        if g.user is not None and not session.get('twofa_pending'):
            return redirect(url_for('feed'))
        error = None
        if request.method == 'POST':
            user = get_db().execute('SELECT * FROM users WHERE username=?', (request.form.get('username', '').lower().strip(),)).fetchone()
            if user and check_password_hash(user['password'], request.form.get('password', '')):
                session.clear()
                session['csrf'] = secrets.token_hex(24)
                session['user_id'] = user['id']
                if user['twofa_enabled']:
                    # The second factor is still outstanding — but see AUTH-01.
                    session['twofa_pending'] = True
                    session['otp_attempts'] = 0
                    return redirect(url_for('login_verify'))
                return redirect(url_for('feed'))
            error = 'That username and password don’t match. Try again.'
        return render_template('auth.html', error=error, signup=False)

    @app.get('/login/verify')
    def login_verify():
        if g.user is None or not session.get('twofa_pending'):
            return redirect(url_for('login'))
        return render_template('verify.html')

    @app.post('/api/2fa/verify')
    def verify_2fa():
        if g.user is None or not session.get('twofa_pending'):
            abort(400, 'No pending verification.')
        code = json_object().get('code', '')
        secret = g.user['totp_secret']
        if secret and totp_valid(secret, code):
            session.pop('twofa_pending', None)
            session.pop('otp_attempts', None)
            return jsonify(ok=True)
        # LAB AUTH-02: wrong codes are counted but never rate-limited or locked
        # out, so a six-digit code is brute-forceable.
        session['otp_attempts'] = session.get('otp_attempts', 0) + 1
        if session['otp_attempts'] >= 10:
            award('AUTH-02')
        return jsonify(ok=False, error='That code is not right. Try again.'), 401

    @app.post('/api/2fa/enable')
    @login_required
    def enable_2fa():
        secret = new_totp_secret()
        get_db().execute('UPDATE users SET twofa_enabled=1, totp_secret=? WHERE id=?', (secret, g.user['id']))
        get_db().commit()
        otpauth = f"otpauth://totp/Common:{g.user['username']}?secret={secret}&issuer=Common"
        return jsonify(ok=True, secret=secret, otpauth=otpauth)

    @app.post('/api/2fa/disable')
    @login_required
    def disable_2fa():
        get_db().execute('UPDATE users SET twofa_enabled=0, totp_secret=NULL WHERE id=?', (g.user['id'],))
        get_db().commit()
        return jsonify(ok=True)

    @app.get('/forgot')
    def forgot():
        if g.user is not None:
            return redirect(url_for('feed'))
        return render_template('forgot.html')

    @app.post('/api/password/forgot')
    def password_forgot():
        username = (json_object().get('username') or '').lower().strip()
        user = get_db().execute('SELECT * FROM users WHERE username=?', (username,)).fetchone()
        token = None
        if user:
            token = secrets.token_urlsafe(24)
            get_db().execute('UPDATE users SET reset_token=? WHERE id=?', (token, user['id']))
            get_db().commit()
        # LAB AUTH-03: a debugging leftover returns the reset token straight to
        # the caller, so anyone can reset any account without inbox access.
        return jsonify(ok=True, sent=bool(user), debug_reset_token=token)

    @app.post('/api/password/reset')
    def password_reset():
        data = json_object()
        username = (data.get('username') or '').lower().strip()
        token = data.get('token') or ''
        password = data.get('password') or ''
        if not isinstance(password, str) or len(password) < 8:
            abort(400, 'Choose a password of at least 8 characters.')
        user = get_db().execute('SELECT * FROM users WHERE username=?', (username,)).fetchone()
        if user is None or not user['reset_token'] or not isinstance(token, str) \
                or not hmac.compare_digest(token, user['reset_token']):
            abort(400, 'That reset link is invalid or has expired.')
        get_db().execute('UPDATE users SET password=?, reset_token=NULL WHERE id=?',
                         (generate_password_hash(password), user['id']))
        get_db().commit()
        award('AUTH-03')
        return jsonify(ok=True)

    @app.post('/logout')
    def logout():
        session.clear()
        return redirect(url_for('login'))

    @app.route('/signup', methods=['GET', 'POST'])
    def signup():
        if g.user is not None:
            return redirect(url_for('feed'))
        error = None
        if request.method == 'POST':
            data = request.form
            username = data.get('username', '').lower().strip()
            name = data.get('name', '').strip()
            email = data.get('email', '').strip().lower()
            if not username.isalnum() or not 3 <= len(username) <= 24 or len(data.get('password', '')) < 8 or not 1 <= len(name) <= 80 or not valid_email(email):
                error = 'Use a 3–24 character username, your name, an email, and a password of at least 8 characters.'
            elif get_db().execute('SELECT id FROM users WHERE username=? OR email=? COLLATE NOCASE', (username, email)).fetchone():
                error = 'That username or email is already in use.'
            else:
                try:
                    cursor = get_db().execute('INSERT INTO users (username,name,email,password) VALUES (?,?,?,?)', (username, name, email, generate_password_hash(data['password'])))
                    get_db().commit()
                except sqlite3.IntegrityError:
                    get_db().rollback()
                    error = 'That username or email is already in use.'
                else:
                    session.clear()
                    session['csrf'] = secrets.token_hex(24)
                    session['user_id'] = cursor.lastrowid
                    return redirect(url_for('feed'))
        return render_template('auth.html', error=error, signup=True)

    # --- Pages -----------------------------------------------------------

    @app.get('/')
    @login_required
    def feed():
        tab = request.args.get('tab', 'feed')
        if tab == 'saved':
            posts = post_query("(p.visibility='public' OR p.user_id=?) AND EXISTS(SELECT 1 FROM saves WHERE post_id=p.id AND user_id=?)", (g.user['id'], g.user['id']))
        else:
            posts = post_query("p.visibility='public'")
        return render_template('feed.html', posts=posts, tab=tab, people=get_db().execute('SELECT * FROM users WHERE id != ? LIMIT 3', (g.user['id'],)).fetchall())

    @app.get('/people/<username>')
    @login_required
    def profile(username):
        user = get_db().execute('SELECT * FROM users WHERE username=?', (username,)).fetchone()
        if user is None:
            abort(404)
        posts = post_query("p.user_id=? AND (p.visibility='public' OR p.user_id=?)", (user['id'], g.user['id']))
        return render_template('profile.html', profile=user, posts=posts, tab='profile')

    @app.get('/posts/<int:post_id>')
    @login_required
    def post_page(post_id):
        posts = post_query('p.id=?', (post_id,))
        # FIXED (was BAC-01): a direct lookup now enforces the same visibility
        # predicate as the feed.
        if not posts or not is_visible(posts[0]):
            abort(404)
        return render_template('post.html', posts=posts, tab='feed')

    @app.get('/settings')
    @login_required
    def settings():
        return render_template('settings.html', tab='settings')

    @app.get('/messages')
    @login_required
    def inbox():
        threads = get_db().execute('''SELECT c.*, (SELECT body FROM messages WHERE conversation_id=c.id ORDER BY id DESC LIMIT 1) AS preview
            FROM conversations c JOIN participants p ON c.id=p.conversation_id WHERE p.user_id=?''', (g.user['id'],)).fetchall()
        return render_template('messages.html', threads=threads, tab='messages')

    @app.get('/staff')
    @admin_required
    def staff():
        return render_template('staff.html', tab='staff', reports=get_db().execute('SELECT * FROM reports').fetchall())

    # --- JSON API --------------------------------------------------------

    def post_collection(posts):
        result = {'posts': [dict(post) for post in posts]}
        if request.args.get('view') == 'cards':
            result['html'] = render_template('_post_cards.html', posts=posts, tab=request.args.get('tab', 'feed'))
        return jsonify(result)

    @app.get('/api/posts')
    @login_required
    def list_posts():
        if request.args.get('tab') == 'saved':
            posts = post_query("(p.visibility='public' OR p.user_id=?) AND EXISTS(SELECT 1 FROM saves WHERE post_id=p.id AND user_id=?)", (g.user['id'], g.user['id']))
        else:
            posts = post_query("p.visibility='public'")
        return post_collection(posts)

    @app.get('/api/users')
    @login_required
    def list_users():
        query = request.args.get('q', '')
        users = get_db().execute('SELECT * FROM users WHERE name LIKE ? OR username LIKE ? ORDER BY id LIMIT 50', (f'%{query}%', f'%{query}%')).fetchall()
        return jsonify(users=[public_user(user) for user in users])

    @app.get('/api/users/<int:user_id>/posts')
    @login_required
    def user_posts(user_id):
        if get_db().execute('SELECT id FROM users WHERE id=?', (user_id,)).fetchone() is None:
            abort(404)
        return post_collection(post_query("p.user_id=? AND (p.visibility='public' OR p.user_id=?)", (user_id, g.user['id'])))

    @app.get('/api/users/<int:user_id>/export')
    @login_required
    def export_user(user_id):
        user = get_db().execute('SELECT * FROM users WHERE id=?', (user_id,)).fetchone()
        if user is None:
            abort(404)
        # LAB BAC-07: an account export with no ownership check. Any member can
        # download another member's full account, including private posts and
        # direct messages.
        if user_id != g.user['id'] and g.user['role'] != 'admin':
            award('BAC-07')
        posts = get_db().execute('SELECT id, body, visibility, created_at FROM posts WHERE user_id=?', (user_id,)).fetchall()
        messages = get_db().execute('SELECT m.conversation_id, m.body, m.created_at FROM messages m WHERE m.sender_id=?', (user_id,)).fetchall()
        return jsonify(
            account={key: user[key] for key in ('id', 'username', 'name', 'email', 'bio', 'location', 'role')},
            posts=[dict(row) for row in posts],
            messages=[dict(row) for row in messages],
        )

    @app.get('/api/conversations')
    @login_required
    def list_conversations():
        rows = get_db().execute('''SELECT c.*, (SELECT body FROM messages WHERE conversation_id=c.id ORDER BY id DESC LIMIT 1) AS preview
            FROM conversations c JOIN participants p ON c.id=p.conversation_id WHERE p.user_id=? ORDER BY c.id DESC''', (g.user['id'],)).fetchall()
        return jsonify(conversations=[dict(row) for row in rows])

    @app.post('/api/conversations')
    @login_required
    def start_conversation():
        user_id = json_object().get('user_id')
        if type(user_id) is not int or user_id == g.user['id']:
            abort(400, 'Choose another neighbor.')
        user = get_db().execute('SELECT * FROM users WHERE id=?', (user_id,)).fetchone()
        if user is None:
            abort(404)
        db = get_db()
        with db:
            existing = db.execute('''SELECT c.id FROM conversations c
                WHERE EXISTS(SELECT 1 FROM participants WHERE conversation_id=c.id AND user_id=?)
                AND EXISTS(SELECT 1 FROM participants WHERE conversation_id=c.id AND user_id=?)
                AND (SELECT count(*) FROM participants WHERE conversation_id=c.id)=2 LIMIT 1''', (g.user['id'], user_id)).fetchone()
            if existing:
                return jsonify(id=existing['id']), 200
            cursor = db.execute('INSERT INTO conversations (subject) VALUES (?)', (f"@{g.user['username']} and @{user['username']}",))
            conversation_id = cursor.lastrowid
            db.executemany('INSERT INTO participants (conversation_id,user_id) VALUES (?,?)', [(conversation_id, g.user['id']), (conversation_id, user_id)])
        return jsonify(id=conversation_id), 201

    @app.get('/api/users/<int:user_id>')
    @login_required
    def user_detail(user_id):
        user = get_db().execute('SELECT * FROM users WHERE id=?', (user_id,)).fetchone()
        if user is None:
            abort(404)
        # FIXED (was INFO-01): the private email is returned only to the owner
        # or an admin.
        payload = public_user(user)
        if user_id == g.user['id'] or g.user['role'] == 'admin':
            payload['email'] = user['email']
        return jsonify(**payload)

    @app.patch('/api/users/<int:user_id>')
    @login_required
    def update_user(user_id):
        data = json_object()
        target = get_db().execute('SELECT * FROM users WHERE id=?', (user_id,)).fetchone()
        if target is None:
            abort(404)
        # FIXED (was BAC-02): only the owner or an admin may edit an account.
        if user_id != g.user['id'] and g.user['role'] != 'admin':
            abort(403)
        # FIXED (was BAC-03): members get a field allowlist that excludes role;
        # only admins may change roles.
        allowed = {'name': 80, 'bio': 500, 'location': 100, 'email': 180}
        if g.user['role'] == 'admin':
            allowed['role'] = 500
        updates = {key: text_value(data, key, limit) for key, limit in allowed.items() if key in data}
        if 'name' in updates and not updates['name']:
            abort(400, 'Your name cannot be blank.')
        if 'email' in updates:
            updates['email'] = updates['email'].lower()
            if not valid_email(updates['email']):
                abort(400, 'Enter an email address.')
            if get_db().execute('SELECT id FROM users WHERE email=? COLLATE NOCASE AND id!=?', (updates['email'], user_id)).fetchone():
                abort(409, 'That email is already in use.')
        if 'role' in updates and updates['role'] not in {'member', 'admin'}:
            abort(400, 'Choose a member or admin role.')
        changed = set()
        if updates:
            columns = ', '.join(f'{key}=?' for key in updates)
            try:
                get_db().execute(f'UPDATE users SET {columns} WHERE id=?', (*updates.values(), user_id))
                get_db().commit()
            except sqlite3.IntegrityError:
                get_db().rollback()
                abort(409, 'That email is already in use.')
            changed = {key for key in updates if updates[key] != target[key]}
        updated = get_db().execute('SELECT * FROM users WHERE id=?', (user_id,)).fetchone()
        result_user = public_user(updated)
        if user_id == g.user['id'] or g.user['role'] == 'admin':
            result_user['email'] = updated['email']
        return jsonify(ok=True, user=result_user, changed_fields=sorted(changed))

    @app.get('/api/posts/<int:post_id>')
    @login_required
    def post_detail(post_id):
        posts = post_query('p.id=?', (post_id,))
        if not posts or not is_visible(posts[0]):
            abort(404)
        if request.args.get('view') == 'cards':
            return post_collection(posts)
        return jsonify(dict(posts[0]))

    @app.post('/api/posts')
    @login_required
    def create_post():
        data = json_object()
        body = text_value(data, 'body', 2000)
        visibility = data.get('visibility', 'public')
        if not body or not isinstance(visibility, str) or visibility not in {'public', 'circle', 'private'}:
            abort(400, 'Write a post of 1–2000 characters and choose an audience.')
        cursor = get_db().execute('INSERT INTO posts (user_id,body,visibility) VALUES (?,?,?)', (g.user['id'], body, visibility))
        get_db().commit()
        return jsonify(id=cursor.lastrowid), 201

    @app.delete('/api/posts/<int:post_id>')
    @login_required
    def delete_post(post_id):
        post = get_db().execute('SELECT * FROM posts WHERE id=?', (post_id,)).fetchone()
        if post is None:
            abort(404)
        # FIXED (was BAC-04): only the author or an admin may delete a post.
        if post['user_id'] != g.user['id'] and g.user['role'] != 'admin':
            abort(403)
        db = get_db()
        with db:
            for table in ('likes', 'saves', 'comments', 'reports'):
                db.execute(f'DELETE FROM {table} WHERE post_id=?', (post_id,))
            db.execute('DELETE FROM posts WHERE id=?', (post_id,))
        return jsonify(ok=True, deleted_post={'id': post['id'], 'user_id': post['user_id']})

    @app.post('/api/posts/<int:post_id>/<action>')
    @login_required
    def post_action(post_id, action):
        post = get_db().execute('SELECT * FROM posts WHERE id=?', (post_id,)).fetchone()
        if post is None:
            abort(404)
        if action not in {'like', 'save'}:
            abort(404)
        # FIXED (was BAC-01): reactions require the post to be visible to you.
        if not is_visible(post):
            abort(404)
        table = {'like': 'likes', 'save': 'saves'}[action]
        db = get_db()
        exists = db.execute(f'SELECT 1 FROM {table} WHERE user_id=? AND post_id=?', (g.user['id'], post_id)).fetchone()
        if exists:
            db.execute(f'DELETE FROM {table} WHERE user_id=? AND post_id=?', (g.user['id'], post_id))
        else:
            db.execute(f'INSERT INTO {table} VALUES (?,?)', (g.user['id'], post_id))
        db.commit()
        return jsonify(active=not bool(exists), count=db.execute(f'SELECT count(*) FROM {table} WHERE post_id=?', (post_id,)).fetchone()[0])

    @app.route('/api/posts/<int:post_id>/comments', methods=['GET', 'POST'])
    @login_required
    def comments(post_id):
        post = get_db().execute('SELECT * FROM posts WHERE id=?', (post_id,)).fetchone()
        if post is None:
            abort(404)
        # FIXED (was BAC-01): comments require the post to be visible to you.
        if not is_visible(post):
            abort(404)
        if request.method == 'POST':
            body = text_value(json_object(), 'body', 1000)
            if not body:
                abort(400, 'Write a comment of 1–1000 characters.')
            get_db().execute('INSERT INTO comments (user_id,post_id,body) VALUES (?,?,?)', (g.user['id'], post_id, body))
            get_db().commit()
        rows = get_db().execute('SELECT c.body, c.user_id, u.name, u.username FROM comments c JOIN users u ON u.id=c.user_id WHERE post_id=? ORDER BY c.id', (post_id,)).fetchall()
        return jsonify([dict(row) for row in rows])

    @app.route('/api/conversations/<int:conversation_id>', methods=['GET', 'POST'])
    @login_required
    def conversation(conversation_id):
        thread = get_db().execute('SELECT * FROM conversations WHERE id=?', (conversation_id,)).fetchone()
        if thread is None:
            abort(404)
        participant = get_db().execute('SELECT 1 FROM participants WHERE conversation_id=? AND user_id=?', (conversation_id, g.user['id'])).fetchone()
        # FIXED (was BAC-05): membership is now required for reads as well as writes.
        if not participant:
            abort(403)
        if request.method == 'POST':
            body = text_value(json_object(), 'body', 2000)
            if not body:
                abort(400, 'Write a message of 1–2000 characters.')
            get_db().execute('INSERT INTO messages (conversation_id,sender_id,body) VALUES (?,?,?)', (conversation_id, g.user['id'], body))
            get_db().commit()
        messages = get_db().execute('SELECT m.*, u.name, u.username FROM messages m JOIN users u ON u.id=m.sender_id WHERE conversation_id=? ORDER BY m.id', (conversation_id,)).fetchall()
        return jsonify(subject=thread['subject'], messages=[dict(m) for m in messages])

    @app.get('/api/staff/reports')
    @admin_required
    def staff_reports():
        # FIXED (was BAC-06): the staff role is enforced on the API, not only
        # in the HTML view.
        return jsonify([dict(r) for r in get_db().execute('SELECT * FROM reports')])

    @app.post('/api/staff/reports/<int:report_id>/resolve')
    @admin_required
    def resolve_report(report_id):
        report = get_db().execute('SELECT * FROM reports WHERE id=?', (report_id,)).fetchone()
        if report is None:
            abort(404)
        get_db().execute("UPDATE reports SET status='resolved' WHERE id=?", (report_id,))
        get_db().commit()
        return jsonify(ok=True)

    @app.post('/api/graphql')
    @login_required
    def graphql():
        document = json_object().get('query')
        if not isinstance(document, str) or not document.strip():
            abort(400, 'Send a GraphQL query string.')
        return jsonify(graphql_execute(document, get_db(), g.user))

    @app.get('/api/search')
    @login_required
    def search():
        # FIXED (was INFO-03): an invalid limit is a 400, not a traceback.
        raw = request.args.get('limit', '10')
        if not raw.lstrip('-').isdigit():
            abort(400, 'The limit must be a whole number.')
        limit = min(max(int(raw), 1), 50)
        query = request.args.get('q', '')
        rows = get_db().execute("SELECT id,username,name,bio,color FROM users WHERE name LIKE ? OR username LIKE ? LIMIT ?", (f'%{query}%', f'%{query}%', limit))
        return jsonify([dict(row) for row in rows])

    @app.get('/robots.txt')
    def robots():
        return 'User-agent: *\nDisallow: /staff\n', 200, {'Content-Type': 'text/plain'}

    @app.get('/api/internal/health')
    def health():
        # FIXED (was INFO-02/04): minimal status, no key, path, or backup clue.
        return jsonify(status='ok', service='common-web')

    @app.errorhandler(Exception)
    def errors(error):
        if isinstance(error, HTTPException):
            if request.path.startswith('/api/'):
                return jsonify(error=error.description), error.code
            return render_template('error.html', code=error.code, message=error.description), error.code
        # FIXED (was INFO-03): no traceback or source path is disclosed.
        app.logger.exception('Unhandled error on %s', request.path)
        if request.path.startswith('/api/'):
            return jsonify(error='Something went wrong.'), 500
        return render_template('error.html', code=500, message='Something went wrong.'), 500

    @app.cli.command('reset-db')
    @click.option('--yes', is_flag=True, help='Skip confirmation; destroys all lab data.')
    def reset_db(yes):
        """Replace the lab database with its original fixtures."""
        if not yes:
            click.confirm('Delete all Common data and restore fixtures?', abort=True)
        close_db()
        Path(app.config['DATABASE']).unlink(missing_ok=True)
        seed(app.config['DATABASE'])
        click.echo('Common fixtures restored.')

    return app


if __name__ == '__main__':
    create_app({'TEMPLATES_AUTO_RELOAD': True}).run(host=os.environ.get('HOST', '127.0.0.1'), port=int(os.environ.get('PORT', '5000')), debug=False)
