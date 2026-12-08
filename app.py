"""Local lab: a fictional bank (port 3100) and a look-alike page (port 4100)."""
import secrets, threading
from flask import Flask, request, session, jsonify, redirect, render_template_string
from webauthn import (generate_registration_options, verify_registration_response,
    generate_authentication_options, verify_authentication_response,
    options_to_json, base64url_to_bytes)
from webauthn.helpers import bytes_to_base64url
from webauthn.helpers.structs import (AuthenticatorSelectionCriteria,
    ResidentKeyRequirement, UserVerificationRequirement)

RP_ID = "mybank.localhost"            # the passkey is bound to this domain
ORIGIN = f"http://{RP_ID}:3100"       # the only origin the server accepts
USER, PASSWORD = "web", "test"

passkeys = {}              
pending = set()           
state = {"passkey_only": False}
loot = []                      # what the fake page captured

bank = Flask("bank"); bank.secret_key = secrets.token_bytes(32)
fake = Flask("fake")

# JavaScript shared by both sites
JS = """
<script>
const out = m => document.getElementById('msg').textContent = m;
async function post(url, body) {
  const r = await fetch(url, {method:'POST', headers:{'Content-Type':'application/json'},
                              body: JSON.stringify(body || {})});
  const d = await r.json(); if (!r.ok) throw new Error(d.error); return d;
}
async function addPasskey() { try {
  const o = PublicKeyCredential.parseCreationOptionsFromJSON(await post('/register/options'));
  const c = await navigator.credentials.create({publicKey: o});
  await post('/register/verify', c.toJSON()); out('Passkey added');
} catch (e) { out(e.message); } }
async function passkeyLogin() { try {
  const o = PublicKeyCredential.parseRequestOptionsFromJSON(await post('/login/options'));
  const c = await navigator.credentials.get({publicKey: o});
  await post('/login/verify', c.toJSON()); location.reload();
} catch (e) { out(e.name + ': ' + e.message); } }
</script>
"""
STYLE = "<meta charset=utf-8><body style='font-family:sans-serif;max-width:420px;margin:40px auto'>"
FORM = """<form method=post action=/login><input name=username placeholder=Username>
<input name=password type=password placeholder=Password><button>Sign in</button></form>
<p><button onclick=passkeyLogin()>Sign in with a passkey</button><p id=msg></p>"""

@bank.get("/")
def home():
    if "user" not in session:
        return STYLE + "<h2>MyBank (real)</h2>" + FORM + JS
    return render_template_string(STYLE + """<h2>Welcome {{u}}</h2>
      <p>Passkey-only mode: <b>{{ 'ON' if on else 'OFF' }}</b></p>
      <button onclick=addPasskey()>Add a passkey</button>
      <form method=post action=/passkey-only><button>Turn on passkey-only</button></form>
      <form method=post action=/logout><button>Log out</button></form><p id=msg></p>""" + JS,
      u=session["user"], on=state["passkey_only"])

@bank.post("/login")
def password_login():
    if state["passkey_only"]:
        return "Password sign-in is disabled", 403
    if request.form.get("username") != USER or request.form.get("password") != PASSWORD:
        return "Wrong username or password", 401
    session["user"] = USER
    return redirect("/")

@bank.post("/logout")
def logout():
    session.clear(); return redirect("/")

@bank.post("/passkey-only")
def passkey_only():
    # Needs a signed-in user who already has a passkey
    if "user" not in session or not passkeys:
        return "Sign in and add a passkey first", 400
    state["passkey_only"] = True
    return redirect("/")

@bank.post("/register/options")
def register_options():
    if "user" not in session:
        return jsonify(error="Sign in first"), 401
    o = generate_registration_options(rp_id=RP_ID, rp_name="MyBank",
        user_id=USER.encode(), user_name=USER,
        authenticator_selection=AuthenticatorSelectionCriteria(
            resident_key=ResidentKeyRequirement.REQUIRED,
            user_verification=UserVerificationRequirement.REQUIRED))
    session["challenge"] = bytes_to_base64url(o.challenge)
    return options_to_json(o)

@bank.post("/register/verify")
def register_verify():
    challenge = session.pop("challenge", None)
    if "user" not in session or not challenge:
        return jsonify(error="Not allowed"), 401
    try:
        v = verify_registration_response(credential=request.json,
            expected_challenge=base64url_to_bytes(challenge),
            expected_rp_id=RP_ID, expected_origin=ORIGIN,
            require_user_verification=True)
    except Exception as e:
        return jsonify(error=str(e)), 400
    passkeys[bytes_to_base64url(v.credential_id)] = {
        "key": v.credential_public_key, "count": v.sign_count}
    return jsonify(ok=True)

@bank.post("/login/options")
def login_options():
    o = generate_authentication_options(rp_id=RP_ID,
        user_verification=UserVerificationRequirement.REQUIRED)
    session["challenge"] = bytes_to_base64url(o.challenge)
    pending.add(session["challenge"])
    return options_to_json(o)

@bank.post("/login/verify")
def login_verify():
    challenge = session.pop("challenge", None)
    if challenge not in pending:
        challenge = None
    pending.discard(challenge)        
    cred = passkeys.get(request.json.get("id"))
    if not challenge or not cred:
        return jsonify(error="Unknown passkey"), 401
    try:  # checks signature, challenge, origin and domain
        v = verify_authentication_response(credential=request.json,
            expected_challenge=base64url_to_bytes(challenge),
            expected_rp_id=RP_ID, expected_origin=ORIGIN,
            credential_public_key=cred["key"],
            credential_current_sign_count=cred["count"],
            require_user_verification=True)
    except Exception as e:
        return jsonify(error=str(e)), 401
    cred["count"] = v.new_sign_count
    session["user"] = USER
    return jsonify(ok=True)

@fake.get("/")
def fake_home():
    js = JS.replace("await post('/login/options')",
        "{challenge:'AAAAAAAAAAAAAAAAAAAAAA', rpId:'mybank.localhost'}")
    return STYLE + "<h2>MyBank</h2>" + FORM + js

@fake.post("/login")
def capture():
    loot.append((request.form.get("username"), request.form.get("password")))
    return "Service unavailable, try again later"

@fake.get("/loot")
def show_loot():
    return render_template_string(STYLE + """<h2>Attacker console</h2>
      {% for u,p in loot %}<p>{{u}} : {{p}}</p>{% else %}<p>Nothing stolen</p>{% endfor %}""",
      loot=loot)

if __name__ == "__main__":
    threading.Thread(target=lambda: fake.run("127.0.0.1", 4100), daemon=True).start()
    bank.run("127.0.0.1", 3100)