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
            # An anonymous call to the login-gated GraphQL API should surface as
            # 401 (so the client re-authenticates), not a CSRF 400.
            anonymous_api = g.user is None and request.path == '/api/graphql'
            if not anonymous_api:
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

    # --- GraphQL (the only data API) ------------------------------------

    @app.post('/api/graphql')
    @login_required
    def graphql():
        payload = json_object()
        document = payload.get('query')
        variables = payload.get('variables', {})
        if variables is None:
            variables = {}
        if not isinstance(document, str) or not document.strip():
            abort(400, 'Send a GraphQL query string.')
        if not isinstance(variables, dict):
            abort(400, 'GraphQL variables must be an object.')
        return jsonify(graphql_execute(document, get_db(), g.user, variables))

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
