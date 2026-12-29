# Email Spoofing & Authentication Defenses

## How Email Spoofing Works
The SMTP protocol was originally designed without strict sender verification, allowing attackers to forge the `From:` display name and header address. Attackers exploit three main techniques:
- **Display Name Spoofing**: Using a trusted name like "IT Support Desk" or "CEO John Smith" backed by an unrelated free webmail or external domain.
- **Lookalike / Cousin Domains**: Registering visually similar domains such as `paypa1-secure.com`, `rnicrosoft-auth.net`, or `company-hr-portal.org` using character substitutions (homoglyphs).
- **Reply-To Hijacking**: Setting a seemingly legitimate `From` address while routing replies to an attacker-controlled mailbox.

## Email Authentication Standards
- **SPF (Sender Policy Framework)**: DNS record listing IP addresses authorized to send email on behalf of a domain.
- **DKIM (DomainKeys Identified Mail)**: Cryptographic signature proving the message header and body were not altered in transit.
- **DMARC (Domain-based Message Authentication, Reporting, and Conformance)**: Policy instructing receiving mail servers how to handle SPF/DKIM failures (`none`, `quarantine`, `reject`).

## Detecting Spoofed Emails as a User
1. Expand the full sender email address rather than trusting the display name alone.
2. Check whether `Reply-To` matches the sender domain.
3. Scrutinize unsolicited password reset, MFA re-enrollment, tax/invoice, and account verification emails.
4. Hover over links without clicking to inspect the true registered domain (the part immediately before the first `/` and TLD).
5. Look for abnormal phrasing, artificial urgency, or requests to bypass standard approval workflows.

## Recommended Email Precautions
Enable phishing-resistant MFA on corporate and personal mailboxes, keep mail filtering strict, use password managers (which refuse to autofill on mismatched lookalike domains), and never approve unexpected MFA push notifications ("MFA fatigue" attacks).
