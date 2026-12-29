# Phishing Attacks Overview

## What Is Phishing
Phishing is a cyberattack in which adversaries masquerade as trustworthy organizations, services, or colleagues to steal sensitive information such as login credentials, credit card details, one-time passwords (OTPs), or banking access. Attacks arrive through email, SMS (smishing), voice calls (vishing), messaging apps, QR codes (quishing), and malicious links.

## Common Attack Types
- **Bulk / Spray-and-Pray Phishing**: Generic messages sent to millions of recipients impersonating major banks, cloud providers, or shipping companies.
- **Spear Phishing**: Targeted attacks customized with a victim's name, job title, company, or recent transaction history.
- **Whaling & Business Email Compromise (BEC)**: High-value impersonation of executives or vendors requesting urgent wire transfers, gift cards, or payroll updates.
- **Clone Phishing**: Copying a legitimate past email (e.g., an invoice or security notice) and replacing its link or attachment with a malicious one.
- **Credential Harvesting**: Hosting lookalike login pages designed to capture usernames, passwords, and MFA session tokens via adversary-in-the-middle (AiTM) proxies.

## High-Confidence Warning Signs
1. Unexpected urgency, fear, or deadlines ("account suspended in 24 hours", "final legal notice").
2. Generic greetings or subtle mismatch between the sender's display name and actual domain.
3. Requests for passwords, OTPs, PINs, seed phrases, or unverified payment updates.
4. Links whose visible anchor text differs from the underlying destination domain.
5. Unexpected attachments (`.zip`, `.html`, `.iso`, macro-enabled `.docm`/`.xlsm`).

## Incident Response Steps
If you suspect a phishing attempt: do not click links, reply, or download attachments. Verify the request using an independent, known-good channel (official app, bookmarked URL, or phone number printed on the back of a bank card). Report the message to your IT security team or email provider, and if credentials were entered, immediately rotate the password, revoke active sessions, and enable phishing-resistant MFA (FIDO2/passkeys).
