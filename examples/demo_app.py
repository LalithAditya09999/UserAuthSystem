"""A tiny app that offers "Sign in with UserAuthSystem". Shows everything a real app has to do.

1. In UserAuthSystem open /manage/apps/ and add an app that runs "on a server" with
       redirect address         http://localhost:9000/callback
       address after logout     http://localhost:9000/
2. python examples/demo_app.py --issuer http://localhost:8000/oauth --client-id ... --client-secret ...
3. Open http://localhost:9000/

Real apps should use a maintained OpenID Connect library (next-auth, Authlib, AppAuth…) and need
only the same three values. This file spells the steps out. Needs: requests, PyJWT[crypto].
"""

import argparse
import base64
import hashlib
import html
import secrets
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlencode, urlsplit

import jwt
import requests

args = argparse.ArgumentParser(description="Demo app for UserAuthSystem sign-in")
args.add_argument("--issuer", default="http://localhost:8000/oauth")
args.add_argument("--client-id", required=True)
args.add_argument("--client-secret", required=True)
args.add_argument("--port", type=int, default=9000)
args = args.parse_args()

HOME = f"http://localhost:{args.port}/"
CALLBACK = f"{HOME}callback"
# One address is enough: discovery says where everything else is.
config = requests.get(f"{args.issuer}/.well-known/openid-configuration", timeout=10).json()
signing_keys = jwt.PyJWKClient(config["jwks_uri"])
waiting, sessions = {}, {}  # a real app keeps these in its session store


class App(BaseHTTPRequestHandler):
    def do_GET(self):
        url = urlsplit(self.path)
        query = {key: values[0] for key, values in parse_qs(url.query).items()}
        pages = {"/": self.home, "/login": self.login, "/callback": self.callback, "/logout": self.logout}
        pages.get(url.path, self.home)(query)

    def session_id(self):
        cookies = dict(c.strip().split("=", 1) for c in self.headers.get("Cookie", "").split(";") if "=" in c)
        return cookies.get("demo", "")

    def home(self, query):
        user = sessions.get(self.session_id())
        if user:
            claims = "".join(f"<li>{html.escape(k)}: {html.escape(str(v))}</li>" for k, v in user["info"].items())
            self.page(f"<h1>Hello {html.escape(user['info']['name'])}</h1><ul>{claims}</ul><a href=/logout>Log out</a>")
        else:
            self.page("<h1>Demo app</h1><a href=/login>Sign in with UserAuthSystem</a>")

    def login(self, query):
        # state ties the answer to this browser, nonce ties the ID token to this request,
        # and PKCE makes a stolen code useless.
        browser, state, nonce, verifier = (secrets.token_urlsafe(48) for _ in range(4))
        waiting[state] = {"browser": browser, "nonce": nonce, "verifier": verifier}
        challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
        self.redirect(config["authorization_endpoint"] + "?" + urlencode({
            "client_id": args.client_id, "redirect_uri": CALLBACK, "response_type": "code",
            "scope": "openid profile email", "state": state, "nonce": nonce,
            "code_challenge": challenge, "code_challenge_method": "S256",
        }), cookie=browser)

    def callback(self, query):
        flow = waiting.pop(query.get("state"), None)
        if not flow or flow["browser"] != self.session_id() or query.get("iss") != config["issuer"]:
            return self.page("<h1>That sign-in didn't start here.</h1><a href=/>Back</a>")
        if "error" in query:
            return self.page(f"<h1>Not signed in: {html.escape(query['error'])}</h1><a href=/>Back</a>")
        tokens = requests.post(config["token_endpoint"], timeout=10, auth=(args.client_id, args.client_secret), data={
            "grant_type": "authorization_code", "code": query["code"], "redirect_uri": CALLBACK,
            "code_verifier": flow["verifier"],
        }).json()
        id_token = tokens["id_token"]
        claims = jwt.decode(
            id_token, signing_keys.get_signing_key_from_jwt(id_token).key, algorithms=["RS256"],
            audience=args.client_id, issuer=config["issuer"],
        )
        if claims["nonce"] != flow["nonce"]:
            return self.page("<h1>Wrong sign-in answer.</h1>")
        bearer = {"Authorization": f"Bearer {tokens['access_token']}"}
        info = requests.get(config["userinfo_endpoint"], headers=bearer, timeout=10).json()
        session = secrets.token_urlsafe(32)  # new session after login; store users by `sub`, never by email
        sessions[session] = {"info": info, "id_token": id_token}
        self.redirect("/", cookie=session)

    def logout(self, query):
        user = sessions.pop(self.session_id(), None)
        target = {"post_logout_redirect_uri": HOME, "client_id": args.client_id}
        if user:
            target["id_token_hint"] = user["id_token"]
        self.redirect(config["end_session_endpoint"] + "?" + urlencode(target))

    def page(self, body):
        data = f"<!doctype html><meta charset=utf-8><title>Demo app</title>{body}".encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.end_headers()
        self.wfile.write(data)

    def redirect(self, url, cookie=None):
        self.send_response(302)
        if cookie:
            self.send_header("Set-Cookie", f"demo={cookie}; HttpOnly; SameSite=Lax; Path=/")
        self.send_header("Location", url)
        self.end_headers()

    def log_message(self, *_):
        pass


print(f"Demo app: {HOME}", flush=True)
HTTPServer(("localhost", args.port), App).serve_forever()
