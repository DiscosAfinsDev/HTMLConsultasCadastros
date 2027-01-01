"""Mercado Livre OAuth with PKCE S256. Standard library only; no secrets in source."""
from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import os
import secrets
import threading
import time
import webbrowser
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, urlencode, urlsplit
from urllib.request import Request

AUTH_URL = 'https://auth.mercadolivre.com.br/authorization'
TOKEN_URL = 'https://api.mercadolibre.com/oauth/token'
CALLBACK_PATH = '/oauth/mercadolivre/callback'


class OAuthError(Exception):
    """Safe error: never contains a token, secret or provider response body."""


def challenge_s256(verifier: str) -> str:
    return base64.urlsafe_b64encode(
        hashlib.sha256(verifier.encode('ascii')).digest()
    ).decode('ascii').rstrip('=')


@dataclass(frozen=True)
class Config:
    client_id: str
    client_secret: str = field(repr=False)
    redirect_uri: str
    scope: str = ''

    def __post_init__(self):
        uri = urlsplit(self.redirect_uri)
        if (uri.scheme != 'https' or not uri.hostname or uri.username
                or uri.password or uri.query or uri.fragment
                or uri.path != CALLBACK_PATH):
            raise OAuthError(
                'ML_REDIRECT_URI exige HTTPS e o caminho '
                + CALLBACK_PATH + ', sem query, fragmento ou credenciais.'
            )
        if not self.client_id.strip() or not self.client_secret.strip():
            raise OAuthError('Configure ML_CLIENT_ID e ML_CLIENT_SECRET no ambiente local.')

    @classmethod
    def from_env(cls):
        return cls(
            os.environ.get('ML_CLIENT_ID', ''),
            os.environ.get('ML_CLIENT_SECRET', ''),
            os.environ.get('ML_REDIRECT_URI', ''),
            os.environ.get('ML_SCOPE', ''),
        )


@dataclass
class Pending:
    verifier: str = field(repr=False)
    expires_at: float = 0


class OAuthClient:
    """Single-user local backend. Pending grants and tokens stay in memory."""

    def __init__(self, config: Config, transport=None, clock=time.monotonic):
        self.config = config
        self.clock = clock
        self.transport = transport or self._post_token
        self._pending: dict[str, Pending] = {}
        self._tokens: dict = {}
        self._expires_at = 0.0
        self._lock = threading.RLock()

    def start(self) -> str:
        verifier = secrets.token_urlsafe(64)  # 86 RFC 7636 characters
        state = secrets.token_urlsafe(32)
        with self._lock:
            now = self.clock()
            self._pending = {s: p for s, p in self._pending.items()
                             if p.expires_at > now}
            if len(self._pending) >= 5:
                raise OAuthError('Muitas autorizacoes pendentes. Aguarde dez minutos.')
            self._pending[state] = Pending(verifier, now + 600)
        params = dict(response_type='code', client_id=self.config.client_id,
                      redirect_uri=self.config.redirect_uri, state=state,
                      code_challenge=challenge_s256(verifier),
                      code_challenge_method='S256')
        if self.config.scope:
            params['scope'] = self.config.scope
        return AUTH_URL + '?' + urlencode(params)

    def complete(self, query: str):
        data = parse_qs(query, keep_blank_values=True)
        states = data.get('state', [])
        if len(states) != 1 or not states[0]:
            raise OAuthError('Retorno sem state unico e valido.')
        received = states[0]
        with self._lock:
            key = next((s for s in self._pending
                        if hmac.compare_digest(s, received)), None)
            pending = self._pending.pop(key, None) if key else None
        if pending is None or self.clock() >= pending.expires_at:
            raise OAuthError('State invalido, expirado ou ja utilizado. Reinicie a autorizacao.')
        if 'error' in data:
            raise OAuthError('Autorizacao recusada pelo provedor. Reinicie quando desejar.')
        codes = data.get('code', [])
        if len(codes) != 1 or not codes[0] or len(codes[0]) > 4096:
            raise OAuthError('Retorno sem codigo de autorizacao unico e valido.')
        payload = dict(grant_type='authorization_code',
                       client_id=self.config.client_id,
                       client_secret=self.config.client_secret,
                       redirect_uri=self.config.redirect_uri,
                       code=codes[0], code_verifier=pending.verifier)
        # Authorization codes are single-use: no automatic retry on uncertain POST.
        with self._lock:
            self._accept(self.transport(payload))

    def _accept(self, data: dict):
        if not isinstance(data, dict) or not isinstance(data.get('access_token'), str):
            raise OAuthError('Resposta OAuth sem access token valido.')
        if not data['access_token']:
            raise OAuthError('Resposta OAuth com access token vazio.')
        try:
            duration = int(data['expires_in'])
        except (KeyError, TypeError, ValueError):
            raise OAuthError('Resposta OAuth sem validade de token.') from None
        if duration <= 0:
            raise OAuthError('Resposta OAuth com validade invalida.')
        self._tokens = dict(data)
        self._expires_at = self.clock() + duration

    def access_token(self) -> str:
        """For internal Python callers only. Never expose this via HTML or HTTP."""
        with self._lock:
            if not self._tokens:
                raise OAuthError('Conta ainda nao autorizada.')
            if self.clock() >= self._expires_at - 60:
                refresh = self._tokens.get('refresh_token')
                if not refresh:
                    raise OAuthError('Token expirando; autorize novamente.')
                try:
                    self._accept(self.transport(dict(
                        grant_type='refresh_token',
                        client_id=self.config.client_id,
                        client_secret=self.config.client_secret,
                        refresh_token=refresh)))
                except Exception:
                    # A refresh token may have been consumed even on timeout.
                    self._tokens = {}
                    self._expires_at = 0
                    raise OAuthError('Renovacao nao confirmada. Autorize novamente.') from None
            return self._tokens['access_token']

    def status(self) -> dict:
        with self._lock:
            return {'authorized': bool(self._tokens),
                    'expires_in': max(0, int(self._expires_at - self.clock()))}

    @staticmethod
    def _post_token(payload: dict) -> dict:
        request = Request(TOKEN_URL, data=urlencode(payload).encode('utf-8'),
                          headers={'Content-Type': 'application/x-www-form-urlencoded',
                                   'Accept': 'application/json',
                                   'User-Agent': 'DiscosAfinsMidias/PKCE-1.0'},
                          method='POST')
        # Do not forward secrets to redirects, including cross-origin redirects.
        from urllib.request import HTTPRedirectHandler, build_opener

        class NoRedirect(HTTPRedirectHandler):
            def redirect_request(self, req, fp, code, msg, headers, newurl):
                return None

        try:
            with build_opener(NoRedirect).open(request, timeout=30) as response:
                raw = response.read(1_000_001)
                if len(raw) > 1_000_000:
                    raise OAuthError('Resposta OAuth excessivamente grande.')
                return json.loads(raw)
        except HTTPError as exc:
            raise OAuthError(f'Provedor recusou a troca OAuth: HTTP {exc.code}.') from None
        except (URLError, TimeoutError, OSError, ValueError):
            raise OAuthError('Falha de rede ou resposta OAuth invalida. Reinicie a autorizacao.') from None


def serve(config: Config, port: int, open_browser: bool = True):
    client = OAuthClient(config)
    expected_host = urlsplit(config.redirect_uri).netloc.lower()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass  # Callback queries contain single-use authorization codes.

        def reply(self, code, message):
            body = message.encode('utf-8')
            self.send_response(code)
            self.send_header('Content-Type', 'text/plain; charset=utf-8')
            self.send_header('Cache-Control', 'no-store')
            self.send_header('Referrer-Policy', 'no-referrer')
            self.send_header('X-Content-Type-Options', 'nosniff')
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            route = urlsplit(self.path)
            host = self.headers.get('Host', '').lower()
            local_hosts = {f'127.0.0.1:{port}', f'localhost:{port}'}
            if host not in local_hosts | {expected_host}:
                return self.reply(400, 'Host nao autorizado.')
            try:
                if route.path == CALLBACK_PATH:
                    client.complete(route.query)
                    return self.reply(200, 'Conta autorizada. Pode fechar esta aba. '
                                      'Tokens apenas na memoria deste processo Python.')
                # These local controls must never be exposed through the HTTPS proxy.
                if host not in local_hosts:
                    return self.reply(404, 'Rota nao encontrada.')
                if route.path == '/status':
                    return self.reply(200, json.dumps(client.status()))
                if route.path == '/':
                    return self.reply(200, 'Backend OAuth PKCE ativo. '
                                      'A autorizacao foi aberta no navegador. '
                                      'Reinicie este processo para uma nova tentativa.')
                return self.reply(404, 'Rota nao encontrada.')
            except OAuthError as exc:
                self.reply(400, str(exc))
            except Exception:
                self.reply(500, 'Falha interna. Reinicie a autorizacao.')

    # Bind before opening authorization: an occupied port must not create a grant.
    server = ThreadingHTTPServer(('127.0.0.1', port), Handler)
    server.daemon_threads = True
    url = client.start()
    print(f'Backend local: http://127.0.0.1:{port}')
    print('Retorno HTTPS configurado: ' + config.redirect_uri)
    print('O retorno HTTPS deve encaminhar SOMENTE ' + CALLBACK_PATH
          + ' para este backend local.')
    if open_browser:
        if not webbrowser.open(url):
            print('Abra a URL de autorizacao abaixo no navegador:\n' + url)
    else:
        print('URL para autorizar no navegador:\n' + url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--port', type=int, default=8766)
    parser.add_argument('--no-browser', action='store_true')
    args = parser.parse_args()
    try:
        serve(Config.from_env(), args.port, not args.no_browser)
    except (OAuthError, OSError) as exc:
        parser.exit(1, str(exc) + '\n')


if __name__ == '__main__':
    main()
