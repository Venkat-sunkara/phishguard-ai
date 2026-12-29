# URL Security & Lexical Threat Indicators

## Why HTTPS Does Not Equal Safe
A common security misconception is that a padlock icon or `https://` prefix guarantees a website is legitimate. **HTTPS only encrypts traffic between the browser and the server—it does not verify the trustworthiness or ownership of the site.** Free, automated TLS certificates (e.g., Let's Encrypt) are routinely issued to phishing domains, meaning a majority of modern phishing sites run over HTTPS.

## Key Static URL Phishing Indicators
- **IP Address Instead of Domain**: Using raw IPv4/IPv6 addresses (e.g., `http://192.0.2.15/login`) bypasses domain reputation and brand ownership signals.
- **Excessive Subdomains**: Embedding a trusted brand inside a subdomain path such as `https://paypal.com.security-check.xyz/login`. The real controlling domain is `security-check.xyz`, not `paypal.com`.
- **The `@` Symbol Trick**: In RFC 3986 URLs, text before `@` can be interpreted as userinfo and ignored by the browser, disguising the true destination host after `@`.
- **Double-Slash Redirects (`//`)**: Extra `//` segments in the URL path often signal open redirects forwarding victims to malicious landing pages.
- **URL Shorteners**: Services like `bit.ly`, `tinyurl.com`, `rb.gy`, or `is.gd` hide the real destination domain until resolved.
- **Suspicious TLDs & High Entropy**: Free or abused top-level domains (`.tk`, `.ml`, `.ga`, `.cf`, `.xyz`, `.top`, `.buzz`, `.click`) combined with random-looking high-entropy strings are frequent in disposable phishing campaigns.
- **Typosquatting & Homographs (Punycode)**: Substituting `l`/`1`, `o`/`0`, `m`/`rn`, or internationalized Unicode domains encoded as `xn--` punycode.
- **Non-Standard Ports**: Legitimate consumer logins almost never use ports like `:8080`, `:8443`, or `:4444`.
- **Urgency & Auth Keywords in Paths**: Repeated use of `login`, `verify`, `update`, `secure`, `signin`, `wallet`, `kyc`, or `suspended` paired with an unverified domain.

## Safe Static Analysis Principle
Security analysts should never visit, curl, or execute an untrusted URL directly from a user workstation or unisolated backend server, as doing so can trigger drive-by exploits, confirm active email addresses to attackers (tracking pixels/unique tokens), or leak internal network metadata. Always perform static lexical feature extraction first and inspect unknown domains only inside properly isolated sandboxes.
