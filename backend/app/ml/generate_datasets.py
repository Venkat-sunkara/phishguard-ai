"""
Generate realistic, challenging, balanced benchmark datasets for PhishGuard AI:
  - backend/datasets/url_dataset.csv
  - backend/datasets/email_dataset.csv
  - backend/datasets/sms_dataset.csv

Realism & anti-shortcut guarantees:
  - HTTPS appears heavily in BOTH phishing (~68%) and legitimate (~82%) URLs.
  - Legitimate URLs include long query strings, auth paths (/login, /verify), subdomains,
    and occasional URL shorteners; subtle phishing URLs use clean short paths on neutral TLDs.
  - Legitimate emails & SMS match phishing length distributions and include benign urgent
    messages ("URGENT: meeting moved", "your account password was reset", real OTP texts,
    short promo codes); phishing includes subtle, polite, low-urgency BEC/credential lures.
  - Zero exact duplicates so train/test splits stay leak-free.

NOTE: You can replace these CSVs with public datasets (UCI Phishing, PhishTank/Tranco,
Kaggle Email/SMS Spam) matching the same column schema and re-run train_models.py anytime.
"""

from __future__ import annotations

import random
import string
from pathlib import Path
import pandas as pd

DATASETS_DIR = Path(__file__).resolve().parent.parent.parent / "datasets"
RNG = random.Random(42)


def _rand_token(length: int = 8, chars: str = string.ascii_lowercase + string.digits) -> str:
    return "".join(RNG.choice(chars) for _ in range(length))


def _rand_hex(length: int = 10) -> str:
    return "".join(RNG.choice("0123456789abcdef") for _ in range(length))


def generate_url_dataset(n_per_class: int = 1400) -> pd.DataFrame:
    legit_domains = [
        "google.com", "github.com", "stackoverflow.com", "microsoft.com",
        "apple.com", "amazon.com", "amazon.in", "wikipedia.org", "reddit.com",
        "linkedin.com", "youtube.com", "netflix.com", "paypal.com", "stripe.com",
        "medium.com", "python.org", "pytorch.org", "scikit-learn.org",
        "mozilla.org", "cloudflare.com", "vercel.com", "notion.so", "slack.com",
        "zoom.us", "dropbox.com", "adobe.com", "bbc.com", "nytimes.com",
        "reuters.com", "espn.com", "spotify.com", "airbnb.com", "booking.com",
        "coursera.org", "edx.org", "khanacademy.org", "hdfcbank.com",
        "icicibank.com", "sbi.co.in", "chase.com", "citibank.com", "npmjs.com",
        "pypi.org", "kaggle.com", "huggingface.co", "openai.com",
        "startup-analytics.io", "cloud-notes.app", "dev-journal.net",
        "campus-portal.edu", "regional-news.info", "tech-forum.online",
        "my-portfolio.site", "acme-corp.com", "nordic-design.co",
    ]
    legit_paths = [
        "", "/", "/about", "/pricing", "/docs/getting-started", "/blog/2025/security-guide",
        "/products/cloud-storage", "/search", "/help/articles/1024", "/en/support",
        "/careers/engineering", "/news/technology", "/dashboard/overview",
        "/account/settings", "/account/security/login", "/signin", "/auth/callback",
        "/verify-email", "/password/reset", "/billing/invoices", "/refund-policy",
        "/releases/latest", "/api/v2/documentation", "/community/questions/45821",
        "/courses/machine-learning", "/research/publications", "/contact-us",
    ]
    legit_queries = [
        "", "", "?page=1", "?q=python+flask+tutorial", "?lang=en&region=us",
        "?ref=homepage", "?utm_source=newsletter&id=42", "?sort=newest&limit=25",
        "?tab=repositories&type=public", "?category=analytics&view=grid",
        "?session=active&redirect=/dashboard", "?token=eyJhbGciOiJIUzI1NiJ9&v=2",
        "?next=/account/profile&lang=en", "?id=98421&hash=a1b2c3d4e5",
    ]
    legit_subs = ["", "", "www.", "docs.", "blog.", "support.", "m.", "dev.", "api.", "help.", "app.", "auth.sso."]

    brands = [
        "paypal", "apple", "microsoft", "google", "amazon", "netflix", "facebook",
        "instagram", "chase", "wellsfargo", "hdfcbank", "icicibank", "sbi",
        "paytm", "phonepe", "dropbox", "docusign", "adobe", "coinbase", "dhl", "fedex",
    ]
    homoglyphs = {
        "paypal": ["paypa1", "pay-pal", "paypall"],
        "apple": ["app1e", "apple-id", "appl3"],
        "microsoft": ["rnicrosoft", "micros0ft", "microsoft-365"],
        "google": ["g00gle", "goog1e", "google-auth"],
        "amazon": ["arnazon", "amaz0n", "amazon-prime"],
        "netflix": ["netf1ix", "netfl1x", "netflix-billing"],
        "facebook": ["faceb00k", "face-book", "fb-security"],
        "instagram": ["instagrarn", "1nstagram", "insta-verify"],
        "chase": ["chas3", "chase-online", "chase-bank"],
        "wellsfargo": ["we11sfargo", "wellsfarg0", "wells-fargo"],
        "hdfcbank": ["hdfc-kyc", "hdfcbank-online", "hdfc-alert"],
        "icicibank": ["icici-kyc", "icicibank-verify", "icici-secure"],
        "sbi": ["sbi-kyc", "onlinesbi-verify", "sbi-update"],
        "paytm": ["paytm-kyc", "paytm-cashback", "paytm-wallet"],
        "phonepe": ["phonepe-reward", "phonepe-kyc", "phonepe-refund"],
        "dropbox": ["dr0pbox", "dropbox-share", "dropbox-docs"],
        "docusign": ["d0cusign", "docusign-view", "docu-sign"],
        "adobe": ["ad0be", "adobe-cloud", "adobe-pdf"],
        "coinbase": ["co1nbase", "coinbase-wallet", "coin-base"],
        "dhl": ["dhl-parcel", "dhl-delivery", "dhl-tracking"],
        "fedex": ["fedex-track", "fedex-customs", "fed-ex"],
    }
    bad_tlds = ["xyz", "top", "tk", "ml", "ga", "cf", "gq", "click", "buzz", "icu", "sbs", "cfd", "online", "site", "shop", "info", "ru", "pw"]
    phish_words = ["login", "verify", "secure", "update", "account", "signin", "kyc", "confirm", "unlock", "billing", "suspend", "auth", "wallet", "reset", "claim", "refund"]
    shorteners = ["bit.ly", "tinyurl.com", "rb.gy", "is.gd", "cutt.ly", "shorturl.at", "t.co", "ow.ly"]
    neutral_tlds = ["com", "net", "org", "co", "io"]

    urls: list[tuple[str, int]] = []
    seen = set()

    # Legitimate URLs (including 10% hard/ambiguous benign cases: shorteners, deep query, /login)
    while sum(1 for _, y in urls if y == 0) < n_per_class:
        mode = RNG.choices(["normal", "complex_legit", "short_legit"], weights=[78, 17, 5])[0]
        scheme = "https" if RNG.random() < 0.82 else "http"
        if mode == "short_legit":
            url = f"https://{RNG.choice(shorteners)}/{_rand_token(6, string.ascii_letters + string.digits)}"
        elif mode == "complex_legit":
            dom = RNG.choice(legit_domains)
            sub = RNG.choice(["auth.", "accounts.", "sso.v2.", "portal.app."])
            path = RNG.choice(["/oauth/login", "/account/verify", "/billing/update", "/security/reset"])
            q = f"?client_id={_rand_hex(12)}&redirect_uri=/home&state={_rand_token(10)}"
            url = f"{scheme}://{sub}{dom}{path}{q}"
        else:
            dom = RNG.choice(legit_domains)
            sub = RNG.choice(legit_subs)
            path = RNG.choice(legit_paths)
            q = RNG.choice(legit_queries)
            if RNG.random() < 0.30:
                path += f"/{RNG.randint(100, 99999)}"
            url = f"{scheme}://{sub}{dom}{path}{q}"
        if url not in seen:
            seen.add(url)
            urls.append((url, 0))

    # Phishing URLs (~68% HTTPS + 12% subtle short clean phishing domains)
    while sum(1 for _, y in urls if y == 1) < n_per_class:
        pattern = RNG.choices(
            ["sub_brand", "typosquat", "ip_url", "shortener", "at_redirect", "high_entropy", "double_slash", "punycode", "nonstd_port", "keyword_path", "stealth_clean"],
            weights=[17, 15, 8, 9, 5, 10, 5, 5, 5, 10, 11],
        )[0]
        scheme = "https" if RNG.random() < 0.68 else "http"
        brand = RNG.choice(brands)
        w1, w2 = RNG.sample(phish_words, 2)
        tld = RNG.choice(bad_tlds) if RNG.random() < 0.65 else RNG.choice(neutral_tlds)

        if pattern == "sub_brand":
            fake_dom = f"{w1}-{_rand_token(5)}.{tld}"
            url = f"{scheme}://{brand}.com.{w2}-{RNG.choice(['check', 'portal', 'desk', 'verify'])}.{fake_dom}/{w1}?session={_rand_hex(12)}"
        elif pattern == "typosquat":
            typo = RNG.choice(homoglyphs[brand])
            suffix = RNG.choice(["-secure", "-login", "-help", "-verify", "-update", ""])
            url = f"{scheme}://{typo}{suffix}.{tld}/{w1}/{w2}?token={_rand_hex(8)}"
        elif pattern == "ip_url":
            ip = f"{RNG.randint(23, 220)}.{RNG.randint(1, 254)}.{RNG.randint(1, 254)}.{RNG.randint(1, 254)}"
            url = f"http://{ip}/{brand}/{w1}.php?id={_rand_hex(8)}"
        elif pattern == "shortener":
            url = f"{scheme}://{RNG.choice(shorteners)}/{_rand_token(7, string.ascii_letters + string.digits)}"
        elif pattern == "at_redirect":
            fake_dom = f"{_rand_token(7)}-{w1}.{tld}"
            url = f"{scheme}://www.{brand}.com@{fake_dom}/{w2}?ref={_rand_token(6)}"
        elif pattern == "high_entropy":
            url = f"{scheme}://{_rand_token(10)}.{_rand_token(15)}.{tld}/{w1}/{_rand_hex(10)}"
        elif pattern == "double_slash":
            fake_dom = f"{w1}-{_rand_token(5)}.{tld}"
            url = f"{scheme}://{fake_dom}//{brand}/{w2}?next=https://{brand}.com"
        elif pattern == "punycode":
            url = f"{scheme}://secure.xn--{brand[:4]}{_rand_token(3)}.{tld}/{w1}/{w2}"
        elif pattern == "nonstd_port":
            port = RNG.choice([8080, 8443, 8000, 4444, 9090, 2083])
            url = f"{scheme}://{brand}-{w1}.{tld}:{port}/{w2}?verify=1"
        elif pattern == "stealth_clean":
            # Subtle realistic phishing domain without obvious brand/keyword spam
            adj = RNG.choice(["client", "member", "service", "notice", "cloud", "access", "portal", "billing"])
            noun = RNG.choice(["hub", "desk", "center", "status", "support", "gateway", "online"])
            url = f"{scheme}://{adj}-{noun}.{RNG.choice(['com', 'net', 'info', 'online', 'site'])}/{RNG.choice(['index', 'doc', 'signin', 'view'])}?id={_rand_hex(6)}"
        else:
            fake_dom = f"{w1}-{w2}-{RNG.choice(['service', 'online', 'portal', 'team'])}.{tld}"
            url = f"{scheme}://www.{fake_dom}/{brand}/{w1}/submit?ref={_rand_hex(6)}"

        if url not in seen:
            seen.add(url)
            urls.append((url, 1))

    return pd.DataFrame(urls, columns=["url", "label"]).sample(frac=1.0, random_state=42).reset_index(drop=True)


def generate_email_dataset(n_per_class: int = 750) -> pd.DataFrame:
    phish_templates = [
        ("URGENT: Your {brand} account has been suspended",
         "Dear Customer, We detected unauthorized login attempts on your {brand} account. Verify your identity within {hrs} hours or your account will be suspended. Click here: {url}"),
        ("Action Required: Confirm your {brand} billing details",
         "Your latest {brand} invoice of {amt} failed. Update your payment and billing information immediately to avoid service termination: {url}"),
        ("Final Notice: Password expires in {hrs} hours",
         "Dear Member, Your {brand} password expires today. Confirm your credentials now or lose mailbox access: {url}"),
        ("Security Alert: Unusual {amt} transaction",
         "We noticed a wire transfer of {amt} from your {brand} account. Cancel it by confirming your OTP and card details here: {url}"),
        ("Congratulations! Claim your {amt} reward",
         "Dear Valued Customer, You won our {brand} cashback lottery prize worth {amt}! Claim your bonus and cover the processing fee before tonight: {url}"),
        ("IT Helpdesk: Mandatory MFA re-verification",
         "All employees must re-activate their Office 365 security token within {hrs} hours. Sign in at {url} right away."),
        ("Shared Document via {brand} - Signature Needed",
         "Hi {name}, please review the confidential payroll update I shared via {brand} at {url} and sign in with your work email to view it."),
        ("Package On Hold: Customs fee {amt}",
         "Your {brand} parcel could not be delivered due to an unpaid fee of {amt}. Confirm your shipping address and debit card details at {url}."),
        ("Quick favor - confidential request",
         "Hi {name}, are you at your desk? I am in a board meeting and need you to process an urgent payment of {amt} or pick up gift cards and send the codes."),
        ("KYC update for your {brand} account",
         "Hello, our records show your {brand} KYC profile needs a quick renewal. Please complete verification at {url} so your card continues working smoothly."),
        # Subtle / low-urgency phishing (no "URGENT" or "Dear Customer"!)
        ("Updated invoice #{ord_id} from {brand}",
         "Hi {name}, attaching the revised invoice #{ord_id} for {amt}. Please sign in through the client portal {url} to approve the transfer when convenient."),
        ("Voicemail notification from {name}",
         "You have a new voicemail message waiting in your corporate {brand} inbox. Listen to the audio file by verifying your email login here: {url}"),
    ]

    legit_templates = [
        ("Weekly Engineering Sync Notes - {topic}",
         "Hi team, Thanks for joining today's {topic} meeting. I uploaded the roadmap notes and sprint tasks to our internal workspace. Let me know before Friday if you want to adjust any milestones."),
        ("Your {brand} order receipt #{ord_id}",
         "Hello {name}, Thank you for your purchase of {amt} on {brand}. Your order #{ord_id} is confirmed and scheduled to ship within 2 business days. View it anytime at {legit_url}"),
        ("URGENT: Sprint deadline moved to {day}",
         "Hi {name}, Quick urgent update from our project lead — the {topic} demo moved to {day} at 10 AM. Please push your latest commits and verify the staging dashboard before tomorrow morning."),
        ("Action Required: Submit timesheet by Friday",
         "Hello {name}, Friendly reminder to verify and submit your weekly project hours in the HR portal before 5 PM on {day}. Reach out to the team lead if you need any billing codes."),
        ("New login to your {brand} account from {city}",
         "Hi {name}, We noticed a sign-in to your {brand} account from {city} on Chrome. If this was you, no action is needed. Otherwise, visit your official {brand} security page directly to review sessions."),
        ("Password reset confirmation for {brand}",
         "Hello {name}, Your {brand} password was updated successfully as requested. We will never ask you to send your password or OTP via email. If this was unexpected, open the official app."),
        ("Invoice #{ord_id} paid successfully",
         "Hello {name}, This confirms receipt of your payment of {amt} for invoice #{ord_id}. Your billing statement is archived in your account dashboard at {legit_url}"),
        ("Project Review: {topic} documentation updated",
         "Hi {name}, I updated the API documentation for {topic} with request examples and test coverage numbers. Please review the pull request when you have time this week: {legit_url}"),
        ("Important notice: Scheduled maintenance on {day}",
         "Dear team, Our internal {brand} staging cluster will undergo routine security patching on {day} from 1 AM to 3 AM. Services may briefly suspend during the window. No action is required."),
        ("Final reminder: Research seminar RSVP",
         "Hi {name}, Last chance to RSVP for Friday's {topic} seminar in Auditorium B. Coffee and lunch will be provided for all registered attendees. Reply to this email to reserve a seat."),
        ("Your {brand} monthly security digest",
         "Hello {name}, Here is your summary of account activity for this month: 2-factor authentication is enabled, 0 suspicious logins detected. Manage notification settings at {legit_url}"),
        ("Interview schedule for {topic} role",
         "Hi {name}, We are pleased to confirm your technical interview with our {topic} engineering team on {day} at 11:00 AM. The calendar invite has been shared separately."),
    ]

    brands = ["PayPal", "Microsoft", "Amazon", "Apple", "HDFC Bank", "ICICI Bank", "SBI", "Chase", "DHL", "DocuSign", "Netflix", "Google"]
    legit_brands = ["GitHub", "Amazon", "Spotify", "Coursera", "Google", "Dropbox", "Adobe", "Slack", "Zoom", "Netflix"]
    names = ["Aarav", "Priya", "Rohan", "Ananya", "David", "Maya", "Kiran", "Sarah", "Vikram", "Elena"]
    topics = ["Machine Learning Pipeline", "React Dashboard", "REST API v2", "RAG Evaluation", "Cloud Migration", "Database Schema"]
    days = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday"]
    cities = ["Bengaluru", "Hyderabad", "London", "New York", "Singapore", "Pune"]
    bad_tlds = ["xyz", "top", "tk", "click", "online", "icu", "sbs", "info", "com"]

    rows: list[tuple[str, str, int]] = []
    seen = set()

    while sum(1 for _, _, y in rows if y == 1) < n_per_class:
        subj_t, body_t = RNG.choice(phish_templates)
        brand = RNG.choice(brands)
        b_slug = brand.lower().replace(" ", "")
        tld = RNG.choice(bad_tlds)
        fake_url = RNG.choice([
            f"https://{b_slug}-secure-{_rand_token(4)}.{tld}/verify?id={_rand_hex(6)}",
            f"https://{b_slug}.com.auth-check.{_rand_token(5)}.{tld}/login",
            f"http://{RNG.randint(40, 210)}.{RNG.randint(1, 250)}.{RNG.randint(1, 250)}.{RNG.randint(1, 250)}/{b_slug}/update",
            f"https://bit.ly/{_rand_token(7)}",
        ])
        hrs = RNG.choice([2, 6, 12, 24, 48])
        amt = RNG.choice(["$499.00", "$1,250.00", "₹18,500", "₹45,000", "$2,900", "£320"])
        ord_id = str(RNG.randint(10000, 99999))
        name = RNG.choice(names)
        extra = RNG.choice(["", " Thank you for your prompt attention.", " Ref: " + _rand_hex(6).upper() + ".", " Best regards, Support."])
        subj = subj_t.format(brand=brand, hrs=hrs, amt=amt, ord_id=ord_id, name=name)
        body = body_t.format(brand=brand, hrs=hrs, amt=amt, url=fake_url, ord_id=ord_id, name=name) + extra
        key = (subj, body)
        if key not in seen:
            seen.add(key)
            rows.append((subj, body, 1))

    while sum(1 for _, _, y in rows if y == 0) < n_per_class:
        subj_t, body_t = RNG.choice(legit_templates)
        brand = RNG.choice(legit_brands)
        b_slug = brand.lower().replace(" ", "")
        legit_url = f"https://{b_slug}.com/{RNG.choice(['account', 'docs', 'orders', 'security', 'billing'])}/{RNG.randint(100, 9999)}"
        name = RNG.choice(names)
        topic = RNG.choice(topics)
        day = RNG.choice(days)
        city = RNG.choice(cities)
        ord_id = str(RNG.randint(100000, 999999))
        amt = RNG.choice(["$19.99", "$49.00", "₹799", "₹2,499", "$120.00"])
        extra = RNG.choice(["", " Best regards,", " Thanks!", " Have a great week!"])
        subj = subj_t.format(brand=brand, name=name, topic=topic, day=day, city=city, ord_id=ord_id, amt=amt)
        body = body_t.format(brand=brand, name=name, topic=topic, day=day, city=city, ord_id=ord_id, amt=amt, legit_url=legit_url) + extra
        key = (subj, body)
        if key not in seen:
            seen.add(key)
            rows.append((subj, body, 0))

    return pd.DataFrame(rows, columns=["subject", "body", "label"]).sample(frac=1.0, random_state=42).reset_index(drop=True)


def generate_sms_dataset(n_per_class: int = 750) -> pd.DataFrame:
    phish_sms = [
        "URGENT: {bank} account blocked due to KYC. Update at {url} to avoid suspension.",
        "Alert! {amt} debited on {bank} card. Share the OTP or cancel now at {url}.",
        "Congrats! You won {amt} in {bank} lottery. Claim prize at {url} (fee applies).",
        "FINAL WARNING: Power disconnected tonight for unpaid bill {amt}. Pay at {url}.",
        "{courier}: Delivery failed, unpaid fee {amt}. Confirm address at {url}.",
        "Your {bank} password expires today. Verify PIN and OTP at {url}.",
        "FREE gift voucher worth {amt}! Claim reward immediately: {url}.",
        "Remote job: earn {amt} daily! Reply YES or register at {url}.",
        "Tax refund {amt} approved. Submit bank details and CVV here: {url}.",
        "I sent {amt} by mistake via UPI. Reply with the 6-digit OTP to refund it.",
        "SIM deactivation in 2 hours. Complete e-KYC now at {url}.",
        "Suspicious login on {bank}! Reset password right away at {url}.",
        # Shorter phishing SMS to match legit lengths!
        "{bank} alert: verify KYC today {url}",
        "Missed parcel {courier}. Reschedule {url}",
        "You won {amt} cashback! Tap {url}",
        "Account locked. Unlock now: {url}",
    ]

    legit_sms = [
        "Your OTP for {bank} login is {otp}. Valid 5 mins. Do NOT share this OTP with anyone.",
        "{bank}: Rs {amt_num} credited to acct ending {last4}. Avl bal: Rs {bal}. Track at {legit_url}",
        "URGENT: Team call moved to 4 PM today. Please join the link on our calendar.",
        "Your {courier} parcel #{ord_id} is out for delivery today. Track: {legit_url}",
        "Reminder: Appointment with Dr. Rao confirmed for {day} at 10:30 AM. Call desk to reschedule.",
        "Happy Birthday! Wishing you an amazing year ahead. Let's catch up soon and celebrate together!",
        "Order #{ord_id} confirmed for Rs {amt_num}. Arriving in 25 mins. View details at {legit_url}",
        "Class alert: AI Lab moved to Room 304 tomorrow at 2 PM. Please bring your laptops for the demo.",
        "Mobile plan of Rs {amt_num} renewed successfully for 28 days. Manage plan on the official app.",
        "Can you verify the sprint numbers before our 5 PM review? Thanks for sending the slides earlier!",
        "{bank} alert: Auto-pay of Rs {amt_num} scheduled on {day} for your recurring cloud subscription.",
        "Flight check-in is open for {day}. Please open the airline app directly to get your boarding pass.",
        # Shorter legit SMS
        "Running 10 mins late, see you soon!",
        "Reached home safely. Good night!",
        "Call me back when free, thanks.",
        "Meeting notes shared in Slack #{last4}.",
    ]

    banks = ["HDFC", "ICICI", "SBI", "Axis", "Chase", "Paytm", "PhonePe", "Citibank"]
    couriers = ["DHL", "FedEx", "BlueDart", "USPS", "UPS"]
    days = ["Monday", "Wednesday", "Friday", "tomorrow", "12 Jan"]
    bad_tlds = ["xyz", "top", "tk", "click", "icu", "sbs", "online"]

    rows: list[tuple[str, int]] = []
    seen = set()

    while sum(1 for _, y in rows if y == 1) < n_per_class:
        tmpl = RNG.choice(phish_sms)
        bank = RNG.choice(banks)
        courier = RNG.choice(couriers)
        amt = RNG.choice(["Rs.25,000", "₹50,000", "$1,200", "$850", "₹15,000", "Rs.10,000"])
        url = RNG.choice([
            f"https://bit.ly/{_rand_token(7)}",
            f"https://tinyurl.com/{_rand_token(7)}",
            f"https://{bank.lower()}-kyc-{_rand_token(3)}.{RNG.choice(bad_tlds)}/v",
            f"http://{RNG.randint(50, 210)}.{RNG.randint(1, 250)}.{RNG.randint(1, 250)}.{RNG.randint(1, 250)}/p",
        ])
        suffix = RNG.choice(["", " Hurry!", f" Ref:{_rand_hex(4).upper()}"])
        msg = tmpl.format(bank=bank, courier=courier, amt=amt, url=url) + suffix
        if msg not in seen:
            seen.add(msg)
            rows.append((msg, 1))

    while sum(1 for _, y in rows if y == 0) < n_per_class:
        tmpl = RNG.choice(legit_sms)
        bank = RNG.choice(banks)
        courier = RNG.choice(couriers)
        otp = str(RNG.randint(100000, 999999))
        last4 = str(RNG.randint(1000, 9999))
        amt_num = str(RNG.choice([299, 499, 750, 1250, 3200, 8500]))
        bal = str(RNG.randint(12000, 95000))
        ord_id = str(RNG.randint(10000, 99999))
        day = RNG.choice(days)
        legit_url = f"https://{RNG.choice(['hdfcbank.com', 'dhl.com', 'fedex.com', 'amazon.in'])}/track/{ord_id}"
        suffix = RNG.choice(["", f" #{_rand_token(4).upper()}", " Thanks!"])
        msg = tmpl.format(bank=bank, courier=courier, otp=otp, last4=last4, amt_num=amt_num, bal=bal, ord_id=ord_id, day=day, legit_url=legit_url) + suffix
        if msg not in seen:
            seen.add(msg)
            rows.append((msg, 0))

    return pd.DataFrame(rows, columns=["message", "label"]).sample(frac=1.0, random_state=42).reset_index(drop=True)


def generate_all() -> None:
    DATASETS_DIR.mkdir(parents=True, exist_ok=True)
    url_df = generate_url_dataset(1400)
    email_df = generate_email_dataset(750)
    sms_df = generate_sms_dataset(750)

    url_df.to_csv(DATASETS_DIR / "url_dataset.csv", index=False)
    email_df.to_csv(DATASETS_DIR / "email_dataset.csv", index=False)
    sms_df.to_csv(DATASETS_DIR / "sms_dataset.csv", index=False)

    print(f"Generated url_dataset.csv:   {len(url_df)} rows (phish={int(url_df.label.sum())}, legit={int((url_df.label == 0).sum())})")
    print(f"Generated email_dataset.csv: {len(email_df)} rows (phish={int(email_df.label.sum())}, legit={int((email_df.label == 0).sum())})")
    print(f"Generated sms_dataset.csv:   {len(sms_df)} rows (phish={int(sms_df.label.sum())}, legit={int((sms_df.label == 0).sum())})")


if __name__ == "__main__":
    generate_all()
