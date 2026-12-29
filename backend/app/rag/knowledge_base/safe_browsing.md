# Safe Browsing & Personal Cybersecurity Practices

## Everyday Safe Browsing Hygiene
- **Use Bookmarks for High-Value Accounts**: Access banking, email, payroll, and cloud admin consoles via saved bookmarks or official mobile apps rather than links in messages.
- **Deploy a Password Manager**: Password managers store exact domain bindings and will not autofill credentials on lookalike phishing sites, making typosquatting immediately obvious.
- **Enable Multi-Factor Authentication (MFA)**: Prefer phishing-resistant methods (FIDO2 security keys, passkeys) or authenticator apps over SMS OTPs wherever possible.
- **Keep Software Updated**: Timely browser, OS, and mobile security patches block known exploitation paths if a malicious link is accidentally opened.

## Reading Domain Names Right-to-Left
When inspecting any URL `https://account.bank.example-login.com/verify`:
1. Locate the scheme (`https://`) and move forward to the **first single `/`**.
2. Read the host immediately to the left of that slash: `example-login.com`.
3. Everything further left (`account.bank.`) is just a **subdomain** controlled by `example-login.com`—it does not mean the real bank owns the page.

## Recovery Checklist After Clicking or Entering Credentials
1. Disconnect or close the suspicious tab immediately; do not download or run any prompted files.
2. Change the compromised password (and any other site reusing that password) from a clean, separate device.
3. Revoke active sessions/tokens and inspect account forwarding rules, recovery emails, and registered MFA devices.
4. Notify your bank immediately if card details, UPI/wallet PINs, or account credentials were exposed.
5. Monitor account activity and credit/transaction alerts closely over the following weeks.
6. Run a reputable endpoint malware scan if any file or mobile app was downloaded.

## Privacy & Data Minimization
When submitting suspicious emails or SMS messages to analysis tools, avoid keeping sensitive personal identifiers, real OTPs, full account numbers, or confidential corporate content stored unnecessarily. Mask or redact personal secrets before archiving scan records.
