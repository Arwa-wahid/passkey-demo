# Passkeys demo (local lab only)

python -m pip install flask requests webauthn==2.2.0
    python app.py

Use a recent Chrome or Edge, with a screen lock (PIN or fingerprint) on the laptop.

- Real bank: http://mybank.localhost:3100  (user `web`, password `test`)
- Fake page: http://mybank-login.localhost:4100
- Attacker console: http://mybank-login.localhost:4100/loot

1. Type the password on the fake page, open /loot, then run `python attack.py` (succeeds).
2. Sign in to the real bank, add a passkey, turn on passkey-only, log out, sign in with the passkey.
3. Run `python attack.py` again (blocked). Then try the
   passkey button on the fake page: the browser raises SecurityError, and /loot gets nothing new.

Restarting app.py resets everything 
