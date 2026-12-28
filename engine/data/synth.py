"""Generate modern-style legitimate and phishing emails to fill the gap in public corpora.

Public datasets are dominated by 2000s spam and mailing-list traffic. They contain almost no
present-day *legitimate* transactional mail (receipts, password resets, sign-in notices,
calendar invites) and little present-day phishing. Without those, a model learns that words
like "password", "account" or "payment" mean phishing. This generator composes emails from
many small, independently-varied parts so the model learns the behaviour that separates the
two classes (asking for secrets, threats, pressure, payment diversion) rather than a template.

Deterministic for a given seed. Run: python data/synth.py --n 12000 --out data/synth.parquet
"""
from __future__ import annotations

import argparse
import random
from pathlib import Path

FIRST = ["Nimal", "Kasun", "Amaya", "Dilshan", "Tharindu", "Ishara", "Sanjaya", "Ruwan", "Priya", "Arjun",
         "Maria", "James", "Sarah", "David", "Emma", "Liam", "Olivia", "Noah", "Sophia", "Lucas", "Mei",
         "Hiro", "Fatima", "Omar", "Elena", "Marco", "Anna", "Tom", "Grace", "Daniel", "Chloe", "Ben",
         "Aisha", "Carlos", "Julia", "Peter", "Nadia", "Kevin", "Laura", "Samuel", "Rachel", "Vikram"]
LAST = ["Perera", "Fernando", "Silva", "Jayasuriya", "Bandara", "Smith", "Johnson", "Brown", "Garcia",
        "Miller", "Chen", "Wang", "Kumar", "Patel", "Nair", "Khan", "Rossi", "Novak", "Tanaka", "Kim",
        "Walker", "Evans", "Morris", "Cooper", "Reed", "Bailey", "Hughes", "Wickramasinghe", "Gunasekara"]
COMPANIES = ["Brightpath Logistics", "Northwind Traders", "Acme Corp", "Globex", "Initech", "Lakeside Dental",
             "Harbor Freight Forwarding", "Bluepeak Software", "Cedar Grove Clinic", "Summit Analytics",
             "Greenfield Foods", "Orion Travel", "Maple Leaf Realty", "Silverline Consulting", "Ceylon Tea Exports",
             "Riverstone Capital", "Kestrel Media", "Pinnacle Engineering", "Sunrise Pharmacy", "Vertex Labs"]
# (display name, sending domain) of real services, used only for legitimate samples.
SERVICES = [("GitHub", "github.com"), ("Google", "google.com"), ("Microsoft", "microsoft.com"),
            ("Dropbox", "dropbox.com"), ("Spotify", "spotify.com"), ("Netflix", "netflix.com"),
            ("Amazon", "amazon.com"), ("PayPal", "paypal.com"), ("LinkedIn", "linkedin.com"),
            ("Slack", "slack.com"), ("Zoom", "zoom.us"), ("Adobe", "adobe.com"), ("Apple", "apple.com"),
            ("Stripe", "stripe.com"), ("Notion", "notion.so"), ("Atlassian", "atlassian.com"),
            ("Uber", "uber.com"), ("Airbnb", "airbnb.com"), ("Booking.com", "booking.com"),
            ("Canva", "canva.com"), ("Figma", "figma.com"), ("Discord", "discord.com"),
            ("Steam", "steampowered.com"), ("eBay", "ebay.com"), ("Shopify", "shopify.com"),
            ("Coursera", "coursera.org"), ("Duolingo", "duolingo.com"), ("Wise", "wise.com"),
            ("Twilio", "twilio.com"), ("DigitalOcean", "digitalocean.com"), ("Trello", "trello.com")]
BRANDS_PHISHED = ["PayPal", "Microsoft 365", "Apple", "Netflix", "Amazon", "DHL", "FedEx", "UPS", "USPS",
                  "Chase", "Wells Fargo", "Bank of America", "HSBC", "Coinbase", "Binance", "MetaMask",
                  "LinkedIn", "Facebook", "Instagram", "DocuSign", "Dropbox", "Adobe", "Zoom", "Outlook",
                  "OneDrive", "SharePoint", "Google", "iCloud", "Spotify", "eBay", "Steam", "WhatsApp",
                  "American Express", "Royal Mail", "Commercial Bank", "Sampath Bank", "Citibank", "Norton"]
BAD_TLDS = ["top", "xyz", "click", "online", "site", "info", "shop", "live", "support", "work", "icu", "cc",
            "com", "net", "com", "net", "org", "co", "io"]
BAD_WORDS = ["secure", "verify", "login", "account", "update", "support", "service", "alert", "billing",
             "help", "auth", "portal", "center", "team", "id", "access", "confirm", "online", "safe"]
PRODUCTS = ["wireless mouse", "USB-C hub", "running shoes", "desk lamp", "phone case", "backpack",
            "mechanical keyboard", "coffee grinder", "yoga mat", "noise-cancelling headphones", "water bottle",
            "monitor stand", "paperback novel", "LED strip lights", "office chair", "rice cooker"]
CITIES = ["Colombo", "London", "Singapore", "New York", "Sydney", "Toronto", "Berlin", "Dubai", "Mumbai",
          "Tokyo", "Lagos", "Moscow", "Sao Paulo", "Kandy", "Chicago", "Amsterdam"]
MONTHS = ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October",
          "November", "December"]
DAYS = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday"]
TOPICS = ["the Q3 roadmap", "the budget review", "the client onboarding plan", "the warehouse audit",
          "next week's release", "the vendor contract", "the hiring plan", "the marketing brief",
          "the security review", "the migration timeline", "the training schedule", "the pricing proposal"]


class Gen:
    def __init__(self, seed: int):
        self.r = random.Random(seed)

    # ------------------------------------------------------------------ helpers
    def c(self, options):
        return self.r.choice(options)

    def maybe(self, text, p=0.5):
        return text if self.r.random() < p else ""

    def name(self):
        return f"{self.c(FIRST)} {self.c(LAST)}"

    def money(self, lo=5, hi=900, sym=None):
        sym = sym or self.c(["$", "$", "$", "£", "€", "Rs. ", "USD "])
        value = self.r.uniform(lo, hi)
        return f"{sym}{value:,.2f}"

    def num(self, digits):
        return "".join(self.c("0123456789") for _ in range(digits))

    def code(self, digits=10):
        return "".join(self.c("ABCDEFGHJKLMNPQRSTUVWXYZ0123456789") for _ in range(digits))

    def date(self):
        return f"{self.c(MONTHS)} {self.r.randint(1, 28)}, {self.r.randint(2023, 2026)}"

    def time(self):
        return f"{self.r.randint(8, 17)}:{self.c(['00', '15', '30', '45'])}"

    def slug(self, text):
        return "".join(ch for ch in text.lower() if ch.isalnum())

    def company_domain(self, company):
        return self.slug(company) + self.c([".com", ".com", ".co", ".io", ".lk", ".co.uk", ".net"])

    def person_addr(self, name, domain):
        first, last = name.lower().split()[0], name.lower().split()[-1]
        return self.c([f"{first}.{last}", f"{first}", f"{first[0]}{last}", f"{first}{last[0]}"]) + "@" + domain

    def bad_domain(self, brand):
        b = self.slug(brand)
        swaps = {"o": "0", "l": "1", "i": "1", "a": "4", "e": "3"}
        if self.r.random() < 0.3:
            pos = [i for i, ch in enumerate(b) if ch in swaps]
            if pos:
                i = self.c(pos)
                b = b[:i] + swaps[b[i]] + b[i + 1:]
        style = self.r.random()
        w1, w2 = self.c(BAD_WORDS), self.c(BAD_WORDS)
        if style < 0.35:
            host = f"{b}-{w1}"
        elif style < 0.6:
            host = f"{w1}-{b}-{w2}"
        elif style < 0.8:
            host = f"{b}{w1}{self.num(2)}"
        else:
            host = f"{w1}{w2}-{self.code(4).lower()}"
        return f"{host}.{self.c(BAD_TLDS)}"

    def bad_url(self, brand):
        domain = self.bad_domain(brand)
        kind = self.r.random()
        path = self.c(["login", "verify", "signin", "secure/update", "account/confirm", "auth", "id/unlock",
                       "billing", "restore", "session", "portal/login.php", "owa/auth", "pay", "claim"])
        if kind < 0.1:
            return f"http://{self.r.randint(23, 212)}.{self.r.randint(1, 250)}.{self.r.randint(1, 250)}.{self.r.randint(2, 250)}/{path}"
        if kind < 0.2:
            return f"https://{self.c(['bit.ly', 'tinyurl.com', 'rb.gy', 'cutt.ly', 't.ly', 'is.gd'])}/{self.code(7).lower()}"
        scheme = self.c(["https://", "https://", "http://"])
        query = self.maybe(f"?{self.c(['id', 'session', 'token', 'ref', 'u'])}={self.code(8).lower()}", 0.5)
        return f"{scheme}{domain}/{path}{query}"

    def greeting(self, name=None, formal=False):
        first = (name or self.name()).split()[0]
        if formal:
            return self.c([f"Dear {first},", f"Dear {name or first},", "Dear Sir/Madam,", f"Hello {first},", "Good morning,"])
        return self.c([f"Hi {first},", f"Hello {first},", f"Hey {first},", f"Hi {first} -", f"{first},", "Hi,", "Hello,", "Hi all,", "Hi team,"])

    def generic_greeting(self):
        return self.c(["Dear Customer,", "Dear User,", "Dear Valued Customer,", "Dear Account Holder,", "Dear Client,",
                       "Dear Member,", "Hello,", "Dear Sir/Madam,", "Attention:", "Dear valued member,", "Hello Dear,",
                       "Dear Email User,", "Dear Customer", "Greetings,"])

    def signoff(self, name=None):
        name = name or self.name()
        return self.c(["Thanks,", "Best,", "Best regards,", "Regards,", "Cheers,", "Kind regards,", "Thank you,", "Many thanks,"]) + "\n" + \
            self.c([name, name.split()[0], name, f"{name}\n{self.c(COMPANIES)}"])

    def noise(self, text, p):
        """Occasional typos / spacing errors, common in phishing."""
        if self.r.random() > p:
            return text
        subs = [("your", "you're"), ("receive", "recieve"), ("account", "acount"), ("immediately", "immediatly"),
                ("verify", "verfy"), ("information", "informations"), ("please", "kindly"), (" will ", " shall "),
                ("security", "secuirty"), ("has been", "have been"), (". ", " . "), ("!", " !")]
        for a, b in self.r.sample(subs, k=self.r.randint(1, 3)):
            text = text.replace(a, b, 1)
        return text

    def join(self, *parts):
        return "\n\n".join(p.strip() for p in parts if p and p.strip())

    # ------------------------------------------------------------------ legitimate mail
    def legit_password_reset(self):
        svc, dom = self.c(SERVICES)
        url = f"https://{dom}/{self.c(['password_reset', 'reset', 'account/recover', 'forgot'])}/{self.code(16).lower()}"
        subj = self.c([f"Reset your {svc} password", f"[{svc}] Please reset your password", f"{svc} password reset request",
                       "Password reset instructions", f"Your {svc} password reset link"])
        body = self.join(
            self.c([f"Hi {self.c(FIRST)},", "Hello,", "Hi there,", ""]),
            self.c([f"We received a request to reset the password for your {svc} account.",
                    f"Someone (hopefully you) asked to reset your {svc} password.",
                    f"We heard that you lost your {svc} password. Sorry about that!",
                    "You recently requested a password reset."]),
            self.c([f"You can use the following link to choose a new password:\n{url}",
                    f"Click the link below to set a new password:\n{url}",
                    f"Reset password: {url}"]),
            self.c([f"This link expires in {self.c(['1 hour', '3 hours', '24 hours', '30 minutes'])}.",
                    f"If you don't use this link within {self.c(['3 hours', '1 hour'])}, it will expire."]),
            self.c(["If you didn't request this, you can safely ignore this email. Your password won't be changed.",
                    "If this wasn't you, no action is needed and your password will stay the same.",
                    "Didn't ask for a new password? You can ignore this message."]),
            self.c([f"Thanks,\nThe {svc} Team", f"- {svc}", f"The {svc} team"]))
        return f"{svc} <noreply@{dom}>", subj, body

    def legit_otp(self):
        svc, dom = self.c(SERVICES)
        code = self.num(self.c([6, 6, 6, 7, 8]))
        subj = self.c([f"Your {svc} verification code", f"{code} is your {svc} code", f"{svc} security code",
                       "Your one-time code", f"Confirm your sign-in to {svc}"])
        body = self.join(
            self.c([f"Your verification code is {code}.", f"Security code: {code}", f"Use this code to finish signing in to {svc}:\n\n{code}",
                    f"Enter this code on the sign-in page to verify it's you: {code}"]),
            self.c([f"This code expires in {self.c(['5', '10', '15'])} minutes.", "The code is valid for a short time."]),
            self.c(["If you didn't request this code, you can safely ignore this email. Someone else might have typed your email address by mistake.",
                    f"Never share this code with anyone. {svc} staff will never ask you for it.",
                    "If you did not try to sign in, you can ignore this message."]),
            self.maybe(f"Thanks,\nThe {svc} account team"))
        return f"{svc} <{self.c(['no-reply', 'noreply', 'account-security-noreply', 'verify'])}@{dom}>", subj, body

    def legit_new_signin(self):
        svc, dom = self.c(SERVICES)
        subj = self.c(["Security alert", f"New sign-in to your {svc} account", f"New login to {svc} from {self.c(['Chrome on Windows', 'Safari on iPhone', 'Firefox on Linux'])}",
                       f"We noticed a new sign-in to your {svc} account"])
        body = self.join(
            self.c([f"We noticed a new sign-in to your {svc} account.", f"Your {svc} account was just signed in to from a new device.",
                    f"A new device signed in to your account."]),
            f"{self.c(['Device', 'Browser'])}: {self.c(['Chrome on Windows', 'Safari on iPhone', 'Edge on Windows', 'Firefox on macOS', 'Android app'])}\n"
            f"Location: {self.c(CITIES)} (approximate)\nTime: {self.date()} {self.time()}",
            self.c(["If this was you, you don't need to do anything.", "If this was you, you can ignore this email.",
                    "Recognise this activity? Great, there's nothing else to do."]),
            self.c([f"If not, we'll help you secure your account: https://{dom}/security",
                    f"If you don't recognise this sign-in, review your account activity at https://{dom}/account/activity and change your password.",
                    f"If this wasn't you, visit https://{dom}/settings/security to review your devices."]),
            self.maybe(f"You received this email to let you know about important changes to your {svc} account and services."))
        return f"{svc} <no-reply@{self.c(['accounts.', 'mail.', ''])}{dom}>", subj, body

    def legit_order(self):
        svc, dom = self.c([("Amazon", "amazon.com"), ("eBay", "ebay.com"), ("Etsy", "etsy.com"), ("Daraz", "daraz.lk"),
                           ("IKEA", "ikea.com"), ("Best Buy", "bestbuy.com"), ("Zalando", "zalando.com"), ("Kapruka", "kapruka.com"),
                           ("Walmart", "walmart.com"), ("Target", "target.com"), ("AliExpress", "aliexpress.com")])
        item, order = self.c(PRODUCTS), f"{self.num(3)}-{self.num(7)}-{self.num(7)}"
        stage = self.c(["confirmed", "shipped", "delivered", "out for delivery"])
        subj = self.c([f"Your {svc} order #{order} has {stage}" if stage in ("shipped",) else f"Your {svc} order is {stage}",
                       f"Order confirmation #{order}", f"Your order of \"{item}\" has shipped", f"Thanks for your order, {self.c(FIRST)}!",
                       f"Delivered: your {svc} package"])
        body = self.join(
            self.c([f"Hello {self.c(FIRST)},", "Hello,", f"Hi {self.c(FIRST)},"]),
            self.c([f"Thanks for shopping with us. Your order has been {stage}.", f"Good news! Your package is {self.c(['on the way', 'on its way', 'arriving soon'])}.",
                    f"We've received your order and will let you know when it ships.", "Your package was delivered."]),
            f"Order # {order}\n{item.capitalize()} - Qty {self.r.randint(1, 3)}\n{self.c(['Order total', 'Total'])}: {self.money(8, 400)}",
            self.c([f"Arriving {self.c(DAYS)}.", f"Estimated delivery: {self.date()}", ""]),
            self.c([f"Track your package: https://www.{dom}/orders/{order}", f"View or manage your order: https://www.{dom}/your-orders/{order}",
                    f"You can view your order details in Your Orders on {dom}."]),
            self.c(["We hope to see you again soon.", f"Thank you for shopping with {svc}.", ""]))
        return f"{svc} <{self.c(['order-update', 'shipment-tracking', 'orders', 'auto-confirm', 'no-reply'])}@{dom}>", subj, body

    def legit_receipt(self):
        svc, dom = self.c(SERVICES)
        amount = self.money(3, 120)
        subj = self.c([f"Your {svc} receipt", f"Receipt for your payment to {svc}", f"Payment received - thank you", f"Your {svc} invoice is available",
                       f"Your receipt from {svc} #{self.num(4)}-{self.num(4)}", f"Your {svc} subscription has renewed"])
        body = self.join(
            self.c(["Thanks for your payment", f"Hi {self.c(FIRST)}, thanks for your payment.", f"This is a receipt for your recent payment.", f"Your subscription renewed successfully."]),
            f"{self.c(['Plan', 'Item', 'Description'])}: {svc} {self.c(['Premium', 'Pro', 'Plus', 'Standard', 'Team', 'Individual'])}\n"
            f"{self.c(['Amount paid', 'Total', 'Amount'])}: {amount}\nDate: {self.date()}\n{self.c(['Payment method', 'Paid with'])}: {self.c(['Visa', 'Mastercard', 'PayPal', 'Amex'])} {self.maybe('ending in ' + self.num(4), 0.7)}\n"
            f"{self.c(['Transaction ID', 'Invoice number', 'Receipt number'])}: {self.code(12)}",
            self.c([f"Your subscription renews automatically. You can manage or cancel your plan anytime from your account page: https://www.{dom}/account",
                    f"View your billing history: https://{dom}/billing", "No action is required. Keep this email for your records.",
                    f"Questions about this charge? Visit our help centre at https://help.{dom}/"]),
            self.maybe(f"{svc}, {self.r.randint(10, 999)} {self.c(['Market St', 'Main Road', 'King Street'])}, {self.c(CITIES)}"))
        return f"{svc} <{self.c(['receipts', 'billing', 'no-reply', 'invoice+statements'])}@{dom}>", subj, body

    def legit_bank(self):
        bank, dom = self.c([("Commercial Bank", "combank.lk"), ("HSBC", "hsbc.com"), ("Chase", "chase.com"), ("Sampath Bank", "sampath.lk"),
                            ("Barclays", "barclays.co.uk"), ("Monzo", "monzo.com"), ("Revolut", "revolut.com"), ("Wise", "wise.com"), ("DBS", "dbs.com")])
        kind = self.c(["statement", "txn", "card", "tip"])
        if kind == "statement":
            subj = f"Your {self.c(['e-Statement', 'statement', 'monthly statement'])} for {self.c(MONTHS)} is ready"
            main = f"Your statement for the account ending {self.num(4)} is now available in {self.c(['online banking', 'the mobile app', 'your secure inbox'])}."
        elif kind == "txn":
            subj = self.c(["Transaction alert", f"You spent {self.money(2, 300)} at {self.c(['Keells', 'Tesco', 'Shell', 'Uber', 'Starbucks'])}", "Payment sent"])
            main = f"A {self.c(['debit', 'card payment', 'transfer'])} of {self.money(2, 800)} was made from your account ending {self.num(4)} on {self.date()}."
        elif kind == "card":
            subj = self.c(["Your new card is on its way", "Your card has been dispatched"])
            main = f"We've sent your replacement card to the address we hold for you. It should arrive within {self.r.randint(3, 7)} working days."
        else:
            subj = self.c(["Staying safe online", "How to spot a scam", "A reminder about fraud"])
            main = "Fraudsters are getting more convincing. Take a moment to read our tips for keeping your money safe."
        body = self.join(
            self.c(["Dear Customer,", f"Dear {self.name()},", f"Hi {self.c(FIRST)},"]),
            main,
            self.c(["For your security we do not include links to sign in. Please log in by typing our address in your browser or by using the mobile app.",
                    f"{bank} will never ask you for your PIN, password or one-time passcode by email, text or phone.",
                    "If you don't recognise this transaction, call the number on the back of your card.",
                    "You don't need to do anything."]),
            self.c([f"Thank you for banking with {bank}.", f"{bank}", f"The {bank} team"]))
        return f"{bank} <{self.c(['estatements', 'alerts', 'no-reply', 'service'])}@{dom}>", subj, body

    def legit_calendar(self):
        organiser = self.name()
        company = self.c(COMPANIES)
        dom = self.company_domain(company)
        what = self.c(["Sprint planning", "Weekly sync", "1:1", "Design review", "Project kickoff", "Budget review", "Interview debrief",
                       "Quarterly business review", "Team lunch", "Client call", "Retro", "Onboarding session"])
        when = f"{self.c(DAYS)} {self.c(MONTHS)[:3]} {self.r.randint(1, 28)}, {self.time()} - {self.time()}"
        subj = self.c([f"Invitation: {what} @ {when}", f"Updated invitation: {what}", f"{what} - {when}", f"Accepted: {what}", f"Reminder: {what} starts in 15 minutes"])
        body = self.join(
            self.c(["You have been invited to the following event.", f"{organiser} invited you to a meeting.", f"{organiser} has updated this event."]),
            f"{what}\nWhen: {when}\n{self.c(['Joining info', 'Where', 'Join'])}: {self.c(['https://meet.google.com/' + self.code(3).lower() + '-' + self.code(4).lower() + '-' + self.code(3).lower(), 'https://zoom.us/j/' + self.num(10), 'https://teams.microsoft.com/l/meetup-join/' + self.code(12), 'Meeting room ' + self.c(['A', 'B', '4.2', 'Kandy']) ])}\n"
            f"Who: {self.person_addr(organiser, dom)} - organizer",
            self.maybe(self.c(["Agenda: review open items and agree owners.", "Please add your updates to the doc beforehand.", "Bring your laptop."])),
            self.c(["Reply: Yes - Maybe - No", "Invitation from Google Calendar: https://calendar.google.com/calendar/", "Microsoft Teams meeting. Join on your computer or mobile app."]))
        return f"{self.c(['Google Calendar <calendar-notification@google.com>', organiser + ' <' + self.person_addr(organiser, dom) + '>'])}", subj, body

    def legit_doc_share(self):
        sharer = self.name()
        doc = self.c(["Q3 Roadmap draft", "Budget 2026.xlsx", "Onboarding checklist", "Meeting notes", "Proposal v2", "Site visit photos",
                      "Design mockups", "Contract redlines", "Team offsite plan", "Release checklist"])
        kind = self.c([("Google Docs", "google.com", "https://docs.google.com/document/d/" + self.code(28) + "/edit?usp=sharing"),
                       ("Google Drive", "google.com", "https://drive.google.com/file/d/" + self.code(28) + "/view"),
                       ("Dropbox", "dropbox.com", "https://www.dropbox.com/scl/fi/" + self.code(14).lower() + "/" + self.slug(doc)),
                       ("OneDrive", "microsoft.com", "https://1drv.ms/x/s!" + self.code(16)),
                       ("Notion", "notion.so", "https://www.notion.so/" + self.slug(doc) + "-" + self.code(20).lower()),
                       ("Figma", "figma.com", "https://www.figma.com/file/" + self.code(18) + "/" + self.slug(doc))])
        subj = self.c([f'{sharer} shared "{doc}" with you', f"Document shared with you: \"{doc}\"", f"{sharer} invited you to edit {doc}", f"{sharer} commented on {doc}"])
        body = self.join(
            self.c([f"{sharer} shared a {self.c(['document', 'file', 'folder'])}", f"{sharer} has invited you to {self.c(['edit', 'view', 'comment on'])} the following {self.c(['document', 'file'])}:"]),
            f"{doc}\n{kind[2]}",
            self.maybe(self.c([f"Hi, can you add your section before {self.c(DAYS)}? Thanks!", "Here's the draft we discussed.", "Latest version attached here, comments welcome.", "No rush on this."]), 0.7),
            self.maybe(f"You are receiving this because {sharer} shared a file with you from {kind[0]}.", 0.5))
        return f"{sharer} (via {kind[0]}) <{self.c(['drive-shares-dm-noreply', 'no-reply', 'notify'])}@{kind[1]}>", subj, body

    def legit_dev_notification(self):
        repo = f"{self.c(['acme', 'bluepeak', 'vertexlabs', 'kestrel', 'summit'])}/{self.c(['payments-api', 'web-app', 'infra', 'mobile', 'docs', 'data-pipeline', 'auth-service'])}"
        num = self.r.randint(12, 4800)
        who = self.c(FIRST).lower() + self.c(["dev", "", "-k", "92", "codes"])
        kind = self.c(["pr", "issue", "ci", "release", "jira"])
        if kind == "pr":
            subj = f"Re: [{repo}] {self.c(['Fix retry backoff in webhook sender', 'Add pagination to list endpoint', 'Bump dependencies', 'Refactor config loading', 'Handle null customer id'])} (PR #{num})"
            main = f"@{who} {self.c(['requested changes on', 'approved', 'commented on'])} this pull request.\n\n{self.c(['Looks good overall, one small nit about naming.', 'Can you add a test for the empty case?', 'LGTM, merging after CI passes.', 'This will conflict with the migration branch, please rebase.'])}"
        elif kind == "issue":
            subj = f"[{repo}] {self.c(['Crash on startup when config missing', 'Timeout uploading large files', 'Typo in README', 'Dark mode contrast is too low'])} (Issue #{num})"
            main = f"@{who} opened a new issue.\n\nSteps to reproduce:\n1. Start the app\n2. {self.c(['Upload a 2GB file', 'Remove config.yaml', 'Open settings'])}\n\nExpected: works. Actual: {self.c(['crash', 'timeout after 30s', 'blank page'])}."
        elif kind == "ci":
            subj = f"[{repo}] Run {self.c(['failed', 'failed', 'succeeded'])}: CI - {self.c(['main', 'develop', 'feature/login'])} ({self.code(7).lower()})"
            main = f"The workflow run for commit {self.code(7).lower()} has finished.\n\nbuild: passed\nunit-tests: {self.c(['failed', 'passed'])}\nlint: passed"
        elif kind == "release":
            subj = f"[{repo}] Release v{self.r.randint(1, 9)}.{self.r.randint(0, 20)}.{self.r.randint(0, 9)}"
            main = "What's changed\n* Fixed a race condition in the scheduler\n* Improved startup time\n* Updated translations"
        else:
            subj = f"[JIRA] ({self.c(['PAY', 'WEB', 'OPS'])}-{num}) {self.c(['Login page layout breaks on mobile', 'Export fails for large reports', 'Add audit log'])}"
            main = f"{self.name()} {self.c(['assigned this issue to you', 'changed the status to In Review', 'added a comment'])}."
        body = self.join(main, f"-\nReply to this email directly, view it on GitHub https://github.com/{repo}/pull/{num}, or unsubscribe.\nYou are receiving this because you {self.c(['authored the thread', 'were mentioned', 'are subscribed to this thread'])}.")
        return f"{who} <notifications@github.com>", subj, body

    def legit_newsletter(self):
        pub, dom = self.c([("The Pragmatic Engineer", "substack.com"), ("Morning Brew", "morningbrew.com"), ("TLDR", "tldrnewsletter.com"),
                           ("Hacker Newsletter", "hackernewsletter.com"), ("The Economist", "economist.com"), ("Medium Daily Digest", "medium.com"),
                           ("Stack Overflow", "stackoverflow.email"), ("Coursera", "coursera.org"), ("Product Hunt", "producthunt.com"),
                           ("NYT Cooking", "nytimes.com"), ("Dev.to", "dev.to"), ("Kaggle", "kaggle.com")])
        subj = self.c([f"{pub} #{self.r.randint(40, 600)}: {self.c(['what happened with the outage?', 'the state of remote work', 'five ideas for the week', 'the numbers behind the headlines'])}",
                       f"This week in {self.c(['tech', 'design', 'data', 'business', 'cooking'])}", f"Your weekly digest from {pub}", f"{self.c(['5', '7', '10'])} stories you may have missed"])
        items = self.r.sample(["A postmortem of last week's multi-region outage, and what it says about dependency management.",
                               "Why senior backend roles are bouncing back.", "A reader question about on-call compensation.",
                               "How one team cut their build time in half.", "The surprising economics of second-hand books.",
                               "Three weeknight dinners that take under 30 minutes.", "An interview with the maintainer of a popular open-source library.",
                               "What the latest rate decision means for borrowers.", "A beginner's guide to reading research papers."], k=3)
        body = self.join(
            self.c([f"Hi, this is the weekly issue of {pub}.", "Good morning. Here's what you need to know today.", f"Welcome back to {pub}."]),
            "Today we cover:\n" + "\n".join(f"{i + 1}. {t}" for i, t in enumerate(items)),
            f"Read the full issue: https://{dom}/p/{self.code(8).lower()}",
            f"You're receiving this because you subscribed to {pub}. Unsubscribe: https://{dom}/unsubscribe/{self.num(5)}")
        return f"{pub} <{self.c(['newsletter', 'hello', 'digest', 'noreply'])}@{dom}>", subj, body

    def legit_marketing(self):
        shop, dom = self.c([("Uniqlo", "uniqlo.com"), ("Nike", "nike.com"), ("IKEA", "ikea.com"), ("Sephora", "sephora.com"), ("H&M", "hm.com"),
                            ("Adidas", "adidas.com"), ("Udemy", "udemy.com"), ("Domino's", "dominos.com"), ("Booking.com", "booking.com"),
                            ("Emirates", "emirates.com"), ("Keells", "keellssuper.com"), ("Decathlon", "decathlon.com"), ("Grammarly", "grammarly.com")])
        pct = self.c([10, 15, 20, 25, 30, 40, 50, 60, 70])
        subj = self.c([f"LAST CHANCE: Up to {pct}% off ends tonight!", f"{pct}% off everything - this weekend only", f"Hurry! Sale ends at midnight",
                       f"New arrivals just dropped", f"{self.c(FIRST)}, your exclusive offer is inside", f"Flash sale: {pct}% off for 24 hours",
                       "Don't miss out - final hours", f"Members get {pct}% off this week", "Free shipping ends today"])
        body = self.join(
            self.c([f"Hurry - the {self.c(['End of Season', 'Mid-Year', 'Black Friday', 'Summer', 'Anniversary'])} Sale ends at midnight!",
                    f"For a limited time, take {pct}% off {self.c(['sitewide', 'selected styles', 'your next order', 'all courses'])}.",
                    "Fresh styles have landed. Be the first to shop the new collection."]),
            self.c([f"Use code {self.code(6)} at checkout.", "Limited stock available, while supplies last.", "No code needed. Discount applied in cart.", ""]),
            f"Shop {self.c(['the sale', 'now', 'new arrivals'])}: https://www.{dom}/{self.c(['sale', 'offers', 'new', 'deals'])}",
            self.c([f"Free shipping on orders over {self.money(30, 99)}.", "Offer valid online only. Terms apply.", ""]),
            f"You are receiving this email because you subscribed to {shop} news. Unsubscribe: https://{self.c(['mail.', 'email.', 'e.'])}{dom}/unsubscribe?u={self.num(5)}")
        return f"{shop} <{self.c(['news', 'offers', 'hello', 'email'])}@{self.c(['mail.', 'email.', 'e.', ''])}{dom}>", subj, body

    def legit_work(self):
        me, you = self.name(), self.name()
        company = self.c(COMPANIES)
        dom = self.company_domain(company)
        topic = self.c(TOPICS)
        kind = self.c(["meeting", "status", "question", "invoice", "it", "hr", "handover", "thanks", "ooo", "minutes", "expense", "approval"])
        g = self.greeting(you, formal=self.r.random() < 0.3)
        if kind == "meeting":
            subj = self.c([f"Quick sync on {topic}?", "Request for a short meeting", f"Can we move {self.c(DAYS)}'s call?", f"Time to chat about {topic}"])
            main = self.c([f"Do you have 30 minutes on {self.c(DAYS)} to go through {topic}? I'm free after {self.time()}.",
                           f"I am writing to request a short meeting to discuss {topic}. I am available any afternoon this week.",
                           f"Something came up on my side. Could we push our call to {self.c(DAYS)} at {self.time()}?"])
        elif kind == "status":
            subj = self.c([f"Weekly update - {topic[4:]}", f"Status: {topic[4:]}", "End of week summary"])
            main = f"Quick update on {topic}:\n- {self.c(['Draft is done and with legal', 'Testing finished on staging', 'Two of three vendors have replied'])}\n- {self.c(['Waiting on numbers from finance', 'One blocker: access to the reporting tool', 'Design review is booked'])}\n- {self.c(['On track for the end of the month', 'Slipping by about a week', 'Should wrap up by ' + self.c(DAYS)])}"
        elif kind == "question":
            subj = self.c([f"Question about {topic}", "Quick question", f"Re: {topic[4:]}"])
            main = self.c([f"Do you know who owns {topic} now that {self.c(FIRST)} has moved teams?", f"Where did we land on {topic}? I can't find the notes.",
                           f"Could you send me the latest version of the deck for {topic}? No rush."])
        elif kind == "invoice":
            subj = f"Invoice {self.c(['INV', 'SI', 'BILL'])}-{self.num(5)} for {self.c(MONTHS)} {self.c(['hosting', 'consulting', 'maintenance', 'services', 'supplies'])}"
            main = f"Please find attached invoice {self.num(5)} for {self.c(MONTHS)} ({self.money(200, 9000)}). Payment terms are {self.c(['30', '14', '45'])} days as usual, to the same account as before.\n\nLet me know if you need a PO reference added."
        elif kind == "it":
            subj = self.c([f"Planned maintenance: {self.c(['email', 'VPN', 'the file server', 'the HR system'])} unavailable {self.c(DAYS)} night", "Wi-Fi upgrade this weekend", "New printer on the 3rd floor"])
            main = f"We will be applying updates this {self.c(DAYS)} between {self.time()} and {self.time()}. The service will be unavailable during that window. No action is required from you.\n\nIf you have questions, raise a ticket on the intranet or call extension {self.num(4)}."
        elif kind == "hr":
            subj = self.c(["Updated leave policy", "Open enrolment starts next month", "Office closed on the public holiday", "Reminder: performance reviews"])
            main = f"We've updated the {self.c(['annual leave', 'remote work', 'expenses', 'travel'])} policy following feedback from the last staff survey. The full policy is on the intranet under People > Policies. Please bring any questions to your next one-to-one."
        elif kind == "handover":
            subj = f"Handover notes - {topic[4:]}"
            main = f"I'm off from {self.c(DAYS)}, so here is where things stand with {topic}. {self.c(FIRST)} has the files and will cover while I'm away. The only open item is the sign-off from finance."
        elif kind == "thanks":
            subj = self.c(["Thank you!", "Great work on the launch", f"Thanks for your help with {topic[4:]}"])
            main = f"Just wanted to say thanks for jumping in on {topic} last week. The client was really happy with how it turned out."
        elif kind == "ooo":
            subj = self.c(["Out of office", "Automatic reply: Out of office", "Away until Monday"])
            main = f"I'm out of the office until {self.c(DAYS)} with limited access to email. For anything urgent please contact {self.name()}."
        elif kind == "minutes":
            subj = f"Minutes: {topic[4:]} meeting {self.date()}"
            main = f"Attendees: {self.name()}, {self.name()}, {self.name()}\n\nDecisions:\n1. Go ahead with option B.\n2. Revisit pricing next quarter.\n\nActions:\n- {self.c(FIRST)} to circulate the draft by {self.c(DAYS)}\n- {self.c(FIRST)} to confirm the budget"
        elif kind == "expense":
            subj = self.c(["Expense report approved", "Your expense claim has been processed", "Reimbursement paid"])
            main = f"Your expense claim for {self.money(10, 600)} ({self.c(['client lunch', 'train tickets', 'conference fee', 'taxi'])}) has been approved and will be included in the next payroll run."
        else:
            subj = self.c([f"Approval needed: {topic[4:]}", "PO for your approval", "Leave request"])
            main = f"Could you approve the {self.c(['purchase order', 'leave request', 'contractor extension'])} in the system when you get a moment? Details are in the ticket. Happy to talk it through if useful."
        body = self.join(g, main, self.signoff(me))
        return f"{me} <{self.person_addr(me, dom)}>", subj, body

    def legit_personal(self):
        me, you = self.name(), self.name()
        kind = self.c(["trip", "family", "money", "photos", "birthday", "sell", "catchup", "recommend"])
        if kind == "trip":
            subj = self.c([f"{self.c(['Ella', 'Lisbon', 'Kyoto', 'the lake', 'camping'])} trip next weekend??", "Weekend plans", "Flights booked!"])
            main = f"Are you still up for the trip? {self.c(FIRST)} found a place for {self.money(40, 200)} a night that sleeps five. Tickets sell out fast so I need to book by {self.c(DAYS)} - can you send me your share whenever you get a chance? Bank transfer or cash on the day, either works."
        elif kind == "family":
            subj = self.c(["Sunday lunch", "Call me when you can", "Grandma's birthday", "Dinner on Friday?"])
            main = f"Mum wants everyone over on {self.c(DAYS)}. Can you bring dessert? Also {self.c(FIRST)} says hi and wants to know when you're visiting next."
        elif kind == "money":
            subj = self.c(["Splitting the bill", "I owe you for dinner", "Rent for this month"])
            main = f"I worked out the bill from {self.c(DAYS)} - it comes to {self.money(8, 60)} each. I've sent you my half. Let me know if I got the maths wrong!"
        elif kind == "photos":
            subj = self.c(["Photos from the wedding", "Pics from the weekend", "That video I mentioned"])
            main = f"Finally uploaded them: https://photos.app.goo.gl/{self.code(12)}\n\nThe one of {self.c(FIRST)} falling in the pool is the highlight."
        elif kind == "birthday":
            subj = self.c(["Happy birthday!!", "Surprise party for " + self.c(FIRST), "Save the date"])
            main = f"We're planning a small thing for {self.c(FIRST)} on the {self.r.randint(1, 28)}th. Keep it quiet! Can you come by 7? Everyone is chipping in about {self.money(5, 25)} for the gift."
        elif kind == "sell":
            subj = self.c(["Is the bike still available?", "Re: sofa for sale", "Your ad"])
            main = f"Hi, I saw your ad for the {self.c(['bike', 'sofa', 'guitar', 'desk'])}. Is it still available? I could come and see it on {self.c(DAYS)} evening and pay cash."
        elif kind == "catchup":
            subj = self.c(["Long time!", "Coffee soon?", "How's the new job?"])
            main = f"It's been ages. How's the new job going? I'm in {self.c(CITIES)} the week of the {self.r.randint(1, 28)}th if you want to grab coffee."
        else:
            subj = self.c(["That book I mentioned", "Dentist recommendation", "Recipe"])
            main = f"Here's the {self.c(['book', 'podcast', 'recipe', 'dentist'])} I was telling you about. Honestly the best I've come across this year. Let me know what you think."
        body = self.join(self.c([f"Hey {you.split()[0]}!", f"Hi {you.split()[0]},", "Hey!", "Hiya,"]), main, self.c([me.split()[0], f"x {me.split()[0]}", f"Talk soon,\n{me.split()[0]}", f"- {me.split()[0]}"]))
        return f"{me} <{self.slug(me)}{self.maybe(self.num(2))}@{self.c(['gmail.com', 'yahoo.com', 'outlook.com', 'icloud.com', 'hotmail.com'])}>", subj, body

    def legit_misc(self):
        kind = self.c(["university", "job", "ticket", "travel", "appointment", "utility", "social", "account_change", "survey", "welcome", "delivery"])
        if kind == "university":
            sender = f"{self.c(['Examinations Division', 'Registrar', 'Library', 'Department Office'])} <{self.c(['exams', 'registrar', 'library', 'office'])}@{self.c(['university.edu', 'mrt.ac.lk', 'cam.ac.uk', 'nus.edu.sg'])}>"
            subj = self.c(["End-semester examination timetable published", "Course registration opens Monday", "Library books due", "Guest lecture this Thursday"])
            body = self.join("Dear Students,", f"The {self.c(['timetable for the end-semester examinations', 'course registration schedule', 'list of approved electives'])} has been published on the student portal. Please check your registered modules carefully and report any issues to the department office before {self.date()}.", "You must bring your student ID to every paper.", self.c(["Examinations Division", "Office of the Registrar"]))
        elif kind == "job":
            co = self.c(COMPANIES)
            sender = f"Careers at {co} <no-reply@{self.c(['greenhouse.io', 'lever.co', 'workday.com', 'smartrecruiters.com'])}>"
            subj = self.c([f"Thank you for applying to {co}", f"Your application to {co}", f"Interview invitation - {co}", f"Update on your application"])
            body = self.join(f"Hi {self.c(FIRST)},", self.c([f"Thanks for applying to the {self.c(['Software Engineer', 'Data Analyst', 'Marketing Associate', 'Intern'])} position at {co}. We've received your application and our team is reviewing it.",
                                                            f"We'd like to invite you to a {self.c(['30-minute video interview', 'phone screen', 'technical interview'])} next week. Please pick a time that suits you using the scheduling link in your candidate portal.",
                                                            "After careful consideration we have decided to move forward with other candidates. We appreciate the time you invested and wish you the best in your search."]),
                             f"Best,\n{co} Talent Team")
        elif kind == "ticket":
            svc, dom = self.c(SERVICES)
            sender = f"{svc} Support <support@{dom}>"
            subj = f"[Ticket #{self.num(6)}] {self.c(['Re: Unable to export report', 'Your request has been received', 'Re: Billing question', 'We have resolved your request'])}"
            body = self.join(f"Hi {self.c(FIRST)},", self.c(["Thanks for getting in touch. I've looked into this and the export should now work - we fixed a permissions issue on our side.",
                                                            "We've received your request and a member of the team will reply within one business day.",
                                                            "I've refunded the duplicate charge. It can take 5-10 business days to appear on your statement."]),
                             "Let me know if there's anything else I can help with.", f"{self.name()}\n{svc} Support")
        elif kind == "travel":
            co, dom = self.c([("Emirates", "emirates.com"), ("Booking.com", "booking.com"), ("Airbnb", "airbnb.com"), ("SriLankan Airlines", "srilankan.com"), ("Trainline", "thetrainline.com"), ("Uber", "uber.com")])
            sender = f"{co} <{self.c(['noreply', 'reservations', 'bookings'])}@{dom}>"
            subj = self.c([f"Your booking confirmation {self.code(6)}", "Your e-ticket receipt", f"Your trip to {self.c(CITIES)}", "Your ride receipt", "Check-in is now open"])
            body = self.join(f"Dear {self.name()},", f"Thank you for booking with {co}. Your reservation is confirmed.",
                             f"Booking reference: {self.code(6)}\n{self.c(CITIES)} to {self.c(CITIES)}\n{self.date()} at {self.time()}\nTotal paid: {self.money(40, 1400)}",
                             f"Manage your booking: https://www.{dom}/manage/{self.code(6)}", "We look forward to welcoming you.")
        elif kind == "appointment":
            co = self.c(["Lakeside Dental", "Cedar Grove Clinic", "City Opticians", "Asiri Hospital", "QuickFix Auto"])
            sender = f"{co} <appointments@{self.slug(co)}.com>"
            subj = self.c(["Appointment reminder", f"Your appointment on {self.c(DAYS)}", "Confirmation of your booking"])
            body = self.join(f"Dear {self.name()},", f"This is a reminder of your appointment with {self.c(['Dr.', 'Dr'])} {self.c(LAST)} on {self.c(DAYS)} {self.date()} at {self.time()}.", "If you need to reschedule, please call the front desk at least 24 hours in advance.", co)
        elif kind == "utility":
            co, dom = self.c([("Dialog", "dialog.lk"), ("Ceylon Electricity Board", "ceb.lk"), ("Vodafone", "vodafone.com"), ("British Gas", "britishgas.co.uk"), ("Comcast", "comcast.com")])
            sender = f"{co} <{self.c(['ebill', 'billing', 'noreply'])}@{dom}>"
            subj = self.c([f"Your {self.c(MONTHS)} bill is ready", "Your e-bill", "Payment received - thank you"])
            body = self.join(f"Dear {self.name()},", f"Your bill for {self.c(MONTHS)} is now available.\n\nAccount number: {self.num(9)}\nAmount due: {self.money(8, 240)}\nDue date: {self.date()}",
                             self.c(["If you pay by direct debit, you don't need to do anything.", f"You can view your bill in the {co} app or by signing in to your account as usual.", "Thank you for your payment."]))
        elif kind == "social":
            svc, dom = self.c([("LinkedIn", "linkedin.com"), ("Facebook", "facebookmail.com"), ("Instagram", "mail.instagram.com"), ("X", "x.com"), ("Discord", "discord.com"), ("Reddit", "redditmail.com"), ("Strava", "strava.com")])
            other = self.name()
            sender = f"{svc} <{self.c(['notifications', 'messages-noreply', 'no-reply'])}@{dom}>"
            subj = self.c([f"{other} accepted your invitation", f"{other} sent you a message", f"{other} mentioned you in a comment", f"You have {self.r.randint(2, 30)} new notifications", f"{other} started following you"])
            body = self.join(self.c([f"{other} accepted your invitation. Explore their network.", f"{other} commented on your post: \"{self.c(['Congrats!', 'Great write-up.', 'So true', 'Where was this taken?'])}\"", f"See what {other} and others have been sharing."]),
                             f"View: https://www.{dom.split('.')[-2]}.com/{self.c(['comm', 'n', 'notifications'])}/{self.code(8).lower()}", f"This email was intended for {self.name()}. Unsubscribe: https://www.{dom.split('.')[-2]}.com/settings/email")
        elif kind == "account_change":
            svc, dom = self.c(SERVICES)
            sender = f"{svc} <no-reply@{dom}>"
            what = self.c(["password was changed", "email address was updated", "two-factor authentication was turned on", "profile was updated", "plan was changed"])
            subj = f"Your {svc} {what}"
            body = self.join(f"Hi {self.c(FIRST)},", f"The {what.split(' was')[0]} for your {svc} account was recently changed. If you made this change, you don't need to do anything else.",
                             f"If you didn't make this change, please reset your password from the {svc} website: https://www.{dom}/forgot", f"Thanks,\nThe {svc} Team")
        elif kind == "survey":
            svc, dom = self.c(SERVICES)
            sender = f"{svc} <feedback@{dom}>"
            subj = self.c(["How did we do?", "Got 2 minutes? Tell us what you think", f"Rate your recent experience with {svc}"])
            body = self.join(f"Hi {self.c(FIRST)},", f"Thanks for contacting {svc} support recently. We'd love to hear how it went. The survey takes about two minutes and is completely optional.", f"Take the survey: https://{dom}/feedback/{self.code(8).lower()}", "Your answers help us improve.")
        elif kind == "welcome":
            svc, dom = self.c(SERVICES)
            sender = f"{svc} <hello@{dom}>"
            subj = self.c([f"Welcome to {svc}!", f"Confirm your email address", f"You're in! Getting started with {svc}"])
            body = self.join(f"Hi {self.c(FIRST)},", f"Welcome to {svc} - we're glad you're here.", self.c([f"Please confirm your email address so we know it's really you: https://{dom}/confirm/{self.code(20).lower()}", "Here are three things to try first:\n1. Complete your profile\n2. Invite a teammate\n3. Explore the templates"]),
                             f"If you didn't create a {svc} account, you can ignore this email.")
        else:
            co, dom = self.c([("DHL Express", "dhl.com"), ("FedEx", "fedex.com"), ("UPS", "ups.com"), ("Royal Mail", "royalmail.com"), ("Sri Lanka Post", "slpost.lk")])
            awb = self.num(10)
            sender = f"{co} <{self.c(['noreply', 'tracking', 'notifications'])}@{dom}>"
            subj = self.c([f"{co} shipment {awb} is scheduled for delivery", "Your parcel is out for delivery", f"Delivered: shipment {awb}"])
            body = self.join(f"Dear {self.name()},", f"Your shipment {awb} from {self.c(CITIES).upper()} is scheduled for delivery {self.c(['today', 'tomorrow', 'on ' + self.c(DAYS)])} by end of day.",
                             f"Track your shipment or change delivery options: https://www.{dom}/track?awb={awb}", self.c(["No payment is required for this shipment.", "A signature may be required.", ""]), f"Thank you for using {co}.")
        return sender, subj, body

    def legit_short(self):
        """One- or two-line notifications. Without these a model treats any terse service message as phishing."""
        svc, dom = self.c(SERVICES + [("Allianz", "allianz.com"), ("United", "united.com"), ("Marriott", "marriott.com"),
                                      ("Nike", "nike.com"), ("Blue Cross", "bluecross.com"), ("Chase", "chase.com"),
                                      ("FedEx", "fedex.com"), ("Delta", "delta.com"), ("Hilton", "hilton.com"), ("Verizon", "verizon.com")])
        event = self.c([
            ("Plan upgrade confirmation", "Your plan was upgraded."), ("Password changed", f"Your {svc} password was changed."),
            ("Booking confirmed", f"Your booking for {self.date()} is confirmed."), ("Payment confirmation", f"Your payment of {self.money(5, 400)} was received."),
            ("Backup completed", "Your files were backed up successfully."), ("Subscription renewed", "Your subscription has been renewed for another year."),
            ("Your order has shipped", f"Your order #{self.num(6)} has shipped."), ("Ticket resolved", f"Your support ticket #{self.num(5)} has been resolved."),
            ("Profile updated", "Your profile was updated."), ("Appointment confirmed", f"Your appointment on {self.c(DAYS)} at {self.time()} is confirmed."),
            ("Your policy is active", "Your insurance policy is now active."), ("Monthly newsletter", "Check out our latest products and offers in this month's newsletter."),
            ("Statement available", f"Your {self.c(MONTHS)} statement is ready."), ("Two-factor authentication enabled", "Two-factor authentication is now turned on for your account."),
            ("Your flight itinerary", f"Your flight to {self.c(CITIES)} is confirmed. Check-in opens 24 hours before departure."),
            ("System status", "All services are operational."), ("Welcome", f"Thanks for signing up for {svc}."),
            ("Delivery update", f"Your package will arrive on {self.c(DAYS)}."), ("Refund processed", f"Your refund of {self.money(5, 200)} has been processed."),
            ("Security update", "We've updated our security practices. Nothing changes for you."), ("Settings updated", "Your account settings were updated."),
            ("Download ready", "Your export is ready to download from your dashboard."), ("Trial started", f"Your free trial of {svc} has started."),
            ("Reminder", f"Reminder: your {self.c(['meeting', 'class', 'webinar', 'service visit'])} starts at {self.time()} tomorrow."),
            ("Enable two-factor authentication", "Secure your account with two-factor authentication. You can set it up in settings."),
            ("Thanks for your feedback", "Thanks for taking the time to share your feedback with us."), ("Invoice paid", f"Invoice {self.num(5)} has been paid. Thank you."),
        ])
        follow = self.c(["View details online.", "No action is needed.", "Contact support if this wasn't you.", "Contact us if you didn't make this change.",
                         "You can review this in your account.", "Thank you for being a customer.", "See your account for details.", "Access new features now.",
                         "Check the status in the app.", "View coverage details in your portal.", "", "", f"Manage it at https://www.{dom}/account",
                         f"Details: https://{dom}/{self.c(['orders', 'account', 'billing', 'help'])}/{self.code(8).lower()}"])
        body = self.join(self.maybe(self.c([f"Hi {self.c(FIRST)},", "Hello,"]), 0.25), f"{event[1]} {follow}".strip(), self.maybe(f"- {svc}", 0.2))
        subject = self.c([event[0], event[0], f"{svc}: {event[0].lower()}", ""])
        return f"{svc} <{self.c(['no-reply', 'support', 'billing', 'news', 'security', 'notifications'])}@{dom}>", subject, body

    def phish_short(self):
        """Terse phishing: the same length as a real notification, but with a demand, a threat or a lure."""
        brand = self.c(BRANDS_PHISHED)
        url = self.bad_url(brand)
        text = self.c([
            ("Verify your account now", f"Your account will be disabled in {self.c(['12', '24', '48'])} hours. Verify at: {url}"),
            ("Unusual sign-in detected", f"We detected unusual sign-in activity. Confirm your identity here: {url}"),
            ("Payment failed", f"Your payment failed. Update your card details to avoid suspension: {url}"),
            ("Package on hold", f"Your package is on hold. Pay the {self.money(1, 4)} fee to release it: {url}"),
            ("Password policy violation", f"Update your password now: {url}"),
            ("Tax refund pending", f"Your refund is delayed. Submit your bank details at: {url}"),
            ("You have won!", f"Congratulations, you won a {self.c(['$500 gift card', 'new iPhone', 'cash prize'])}! Claim it here: {url}"),
            ("Invoice attached", f"Please review the attached invoice: [attachment: invoice_{self.num(4)}.{self.c(['html', 'exe', 'docm', 'htm'])}]"),
            ("Urgent request", f"Are you free? I need you to buy {self.r.randint(3, 8)} gift cards right now and send me the codes."),
            ("Mailbox full", f"Your mailbox is full. Click to keep receiving email: {url}"),
            ("Account suspended", f"Your {brand} account has been suspended. Restore access: {url}"),
            ("Security alert", f"Someone has your password. Secure your account immediately: {url}"),
            ("Document shared with you", f"A secure document is waiting. Sign in with your email password to view: {url}"),
            ("Your order is on hold", f"Update payment details to release your order: {url}"),
            ("Final notice", f"Final notice: confirm your details today or lose access. {url}"),
            ("Wire transfer", "Please process the wire transfer today and keep it confidential. I'll explain later."),
            ("Voicemail received", f"You have a new voicemail. Listen here: {url}"),
            ("Wallet verification", f"Enter your recovery phrase to verify your wallet: {url}"),
        ])
        return self.bad_sender(brand, self.c(["Support", "Security", "", "Team"])), self.c([text[0], text[0], ""]), self.noise(text[1], 0.15)

    # ------------------------------------------------------------------ phishing mail
    def urgency(self):
        return self.c([f"within {self.c(['12', '24', '48', '72'])} hours", "immediately", "today", "before the end of the day", "as soon as possible",
                       f"within {self.c(['2', '3'])} days", "right away", "without delay", "by tonight"])

    def threat(self):
        return self.c(["your account will be permanently suspended", "your account will be closed", "you will lose access to your account",
                       "your access will be terminated", "your account will be locked", "all your data will be deleted",
                       "your service will be interrupted", "we will be forced to deactivate your account", "your mailbox will be disabled",
                       "your funds may be lost", "your membership will be cancelled"])

    def phish_credential(self):
        brand = self.c(BRANDS_PHISHED)
        url = self.bad_url(brand)
        problem = self.c([f"We noticed unusual activity in your {brand} account.", f"We detected an unauthorized login attempt on your {brand} account from {self.c(CITIES)}.",
                          f"Your {brand} account has been limited.", f"We were unable to verify your account information.", f"Your {brand} account has been temporarily suspended for security reasons.",
                          f"Someone tried to sign in to your account from an unrecognized device.", f"Our system detected a problem with your account details.",
                          f"We have updated our terms of service and you must re-confirm your account.", "A recent review of your account found information that is incomplete or out of date.",
                          f"Your {brand} ID was used to sign in on a new device in {self.c(CITIES)}."])
        action = self.c([f"To restore full access you must verify your identity {self.urgency()}.", f"Please confirm your account details {self.urgency()}.",
                         f"Log in and complete the verification steps {self.urgency()}.", "You must validate your information to continue using our services.",
                         f"Click the link below and sign in to secure your account.", f"Verify your identity now to avoid interruption.",
                         "Confirm your password and security questions at the secure link below."])
        cta = self.c([f"Verify now: {url}", f"{url}", f"Click here to verify your account:\n{url}", f"CONFIRM MY ACCOUNT: {url}", f"Secure login: {url}",
                      f"Restore access here -> {url}", f"Update your information: {url}"])
        consequence = self.c([f"If you do not verify {self.urgency()}, {self.threat()}.", f"Failure to comply will mean {self.threat()}.",
                              f"Failure to verify will result in permanent suspension of your account.", f"Please note that if we do not hear from you {self.urgency()} {self.threat()}.",
                              f"This link expires in {self.c(['2', '6', '12', '24'])} hours.", ""])
        subj = self.c([f"Your {brand} account has been limited", f"Action required: verify your {brand} account", f"Security Alert: Unusual sign-in detected",
                       f"[{brand}] Your account will be suspended", f"Important: confirm your {brand} details", f"Your {brand} ID has been locked", f"Urgent notification from {brand}",
                       f"{brand}: unusual activity on your account", f"Final notice: account verification required", f"We've limited your account", f"Re: Case ID {self.code(8)}",
                       f"Your account access is restricted", "Verify your identity"])
        body = self.join(self.generic_greeting(), problem, action, cta, consequence,
                         self.c([f"Sincerely,\n{brand}", f"{brand} Security Team", f"The {brand} Team", f"{brand} Support", f"Thank you,\n{brand} Customer Service", f"Copyright {brand} {self.r.randint(2022, 2026)}. All rights reserved."]))
        return self.bad_sender(brand, self.c(["Support", "Security", "Service", "Team", "Alerts", ""])), subj, self.noise(body, 0.25)

    def bad_sender(self, brand, suffix=""):
        display = f"{brand} {suffix}".strip()
        style = self.r.random()
        local = self.c(["no-reply", "support", "security", "service", "alerts", "info", "admin", "notification", "billing"])
        if style < 0.75:
            return f"{display} <{local}@{self.bad_domain(brand)}>"
        return f"{display} <{self.slug(brand)}.{local}{self.num(3)}@{self.c(['gmail.com', 'outlook.com', 'yahoo.com', 'hotmail.com'])}>"

    def phish_it(self):
        url = self.bad_url("webmail")
        kind = self.c(["expiry", "quota", "upgrade", "mfa", "quarantine", "deactivate"])
        if kind == "expiry":
            subj = self.c(["Action Required: Your password expires today", "Password expiry notification", f"Your password will expire in {self.r.randint(1, 3)} days"])
            main = f"Your {self.c(['Microsoft 365', 'email', 'Office 365', 'network', 'Outlook'])} password is set to expire {self.c(['today', 'in 24 hours', 'tomorrow'])}. To avoid losing access to your mailbox you must confirm your current password.\n\n{self.c(['Keep my current password', 'Keep same password', 'Re-validate password'])}: {url}"
        elif kind == "quota":
            subj = self.c(["Mailbox storage 99% full", "Your mailbox is almost full", "Mail delivery failure: quota exceeded", "WARNING: mailbox quota exceeded"])
            main = f"Your mailbox has exceeded its storage limit. Incoming messages will be {self.c(['rejected', 'returned to sender', 'deleted'])}.\n\nClick below to {self.c(['upgrade your quota for free', 'increase your storage', 'validate your mailbox'])} and avoid loss of important emails:\n{url}"
        elif kind == "upgrade":
            subj = self.c(["Email server upgrade - action required", "Mandatory webmail migration", "Important: mailbox verification"])
            main = f"We are upgrading all mailboxes to the new {self.c(['Outlook Web', 'webmail', 'Exchange'])} platform. All users must log in and verify their mailbox {self.urgency()} or {self.threat()}.\n\nVerify mailbox: {url}"
        elif kind == "mfa":
            subj = self.c(["Multi-factor authentication expires today", "MFA re-enrollment required", "Your authenticator needs to be re-synced"])
            main = f"Your multi-factor authentication (MFA) enrollment expires today. To keep access to email and Teams, {self.c(['scan the QR code in the attached image with your mobile phone camera', 'follow the link below', 'open the attached PDF and scan the code'])} and sign in to re-enroll your device.\n\n{self.maybe(url, 0.6)}\n\nStaff who do not re-enroll before {self.time()} will be locked out."
        elif kind == "quarantine":
            subj = self.c([f"You have {self.r.randint(3, 14)} quarantined messages", "Pending messages on hold", "Message delivery delayed"])
            main = f"{self.r.randint(3, 14)} incoming messages were not delivered to your inbox and are being held on the server. Review and release them {self.urgency()} or they will be deleted.\n\nRelease messages to inbox: {url}"
        else:
            subj = self.c(["Account deactivation request received", "Your email account will be closed", "Confirm deactivation"])
            main = f"We received a request to deactivate your email account. If you did not make this request, cancel it now by signing in below. Otherwise {self.threat()} {self.urgency()}.\n\nCancel request: {url}"
        body = self.join(self.c(["Dear User,", "Hello,", "Dear Email User,", "Attention,", "Dear Staff,", "Dear Colleague,"]), main,
                         self.c(["IT Help Desk", "System Administrator", "Mail Administrator", "IT Security Team", "Microsoft Account Team", "Technical Support"]))
        sender = f"{self.c(['IT Help Desk', 'Mail Administrator', 'Microsoft 365 Team', 'IT Support', 'System Admin', 'Email Security'])} <{self.c(['admin', 'helpdesk', 'no-reply', 'it-support', 'postmaster'])}@{self.bad_domain(self.c(['webmail', 'office365', 'outlook', 'mailbox', 'microsoft']))}>"
        return sender, subj, self.noise(body, 0.2)

    def phish_delivery(self):
        brand = self.c(["DHL", "FedEx", "UPS", "USPS", "Royal Mail", "DPD", "Sri Lanka Post", "Aramex", "Evri"])
        url = self.bad_url(brand)
        fee = self.money(0.99, 4.99)
        track = self.code(2) + self.num(9)
        subj = self.c([f"Your package is on hold - {self.c(['customs fee', 'shipping fee', 'address'])} issue ({track})", f"{brand}: delivery attempt failed", f"Action needed: we could not deliver your parcel",
                       f"Your parcel {track} is waiting", f"Shipment on hold: incomplete address", f"{brand} notification: redelivery required"])
        body = self.join(self.c(["Hello,", "Dear Customer,", "Dear recipient,"]),
                         self.c([f"We attempted to deliver your parcel today but {self.c(['nobody was home', 'the address was incomplete', 'it is being held at our depot because of an unpaid customs fee of ' + fee])}.",
                                 f"Your package could not be delivered due to an unpaid {self.c(['shipping', 'customs', 'handling'])} fee of {fee}.",
                                 f"Your shipment {track} is on hold because the delivery address is incorrect."]),
                         self.c([f"Pay the fee now to schedule redelivery: {url}", f"Confirm your address and pay the redelivery charge here: {url}", f"Reschedule your delivery: {url}", f"Update your delivery details {self.urgency()}: {url}"]),
                         self.c([f"If the fee is not paid within {self.r.randint(2, 5)} days the parcel will be returned to the sender.", "Unclaimed parcels are returned after 48 hours.", ""]),
                         f"{brand} {self.c(['Customer Service', 'Express', 'Delivery Team', 'Support'])}")
        return self.bad_sender(brand, self.c(["Express", "Delivery", "Tracking", ""])), subj, self.noise(body, 0.2)

    def phish_billing(self):
        brand = self.c(["Netflix", "Spotify", "Amazon Prime", "Apple", "iCloud", "Disney+", "Norton", "McAfee", "Microsoft 365", "YouTube Premium", "Adobe", "PayPal", "Dialog"])
        url = self.bad_url(brand)
        subj = self.c(["Payment declined - update your billing information", f"Your {brand} membership is on hold", f"We couldn't process your payment", f"Your subscription has expired",
                       f"Billing problem with your {brand} account", "Update your payment method to avoid interruption", f"Your {brand} storage is full"])
        body = self.join(self.c(["Hi,", "Dear Customer,", "Hello,", "Dear Member,"]),
                         self.c([f"We were unable to process your last payment and your membership will be cancelled {self.c(['today', 'in 24 hours', 'soon'])}.",
                                 f"Your payment method was declined. To keep your {brand} subscription active, please update your card details.",
                                 f"Your {brand} subscription could not be renewed because your credit card has expired.",
                                 f"Your {brand} storage is full and your photos and files will be deleted unless you upgrade."]),
                         self.c([f"UPDATE ACCOUNT NOW: {url}", f"Update your payment details: {url}", f"Enter your card details here to continue: {url}", f"Renew now and get {self.c(['50%', '1 month', '90 days'])} free: {url}"]),
                         self.c([f"If we do not receive payment {self.urgency()}, {self.threat()}.", ""]),
                         f"{self.c(['The', '-', ''])} {brand} Team")
        return self.bad_sender(brand, self.c(["Billing", "", "Support", "Membership"])), subj, self.noise(body, 0.2)

    def phish_bec(self):
        boss = self.name()
        company = self.c(COMPANIES)
        title = self.c(["CEO", "Managing Director", "CFO", "Director", "President", "Head of Finance", "Founder", "VP Operations"])
        kind = self.c(["gift", "wire", "payroll", "vendor", "available", "w2", "invoice"])
        free = self.c(["gmail.com", "outlook.com", "yahoo.com", "icloud.com", "aol.com", "mail.com", "protonmail.com"])
        sender = f"{boss} <{self.c([self.slug(boss), 'ceo.' + self.slug(boss), self.slug(boss) + '.office', 'office.' + self.slug(boss) + self.num(2), 'executive' + self.num(3)])}@{free}>"
        if kind == "gift":
            card = self.c(["Apple", "Amazon", "Google Play", "Steam", "iTunes", "Visa", "eBay"])
            subj = self.c(["quick task", "Are you available?", "Urgent request", "Need a favor", "Hello", "Quick favour", "Are you at your desk"])
            main = f"{self.c(['Are you at your desk?', 'Are you free right now?', 'I need a quick favour.'])} I'm {self.c(['heading into a board meeting', 'in a conference', 'in back to back meetings', 'travelling'])} and can't take calls. I need you to pick up {self.r.randint(3, 10)} {card} gift cards, {self.c(['$100', '$200', '$50', '$500'])} each, for {self.c(['a client presentation', 'staff rewards', 'some clients', 'a surprise for the team'])}. {self.c(['Scratch the backs and email me photos of the codes', 'Send me pictures of the codes', 'Email me the card numbers and PINs'])} as soon as you have them. I'll reimburse you {self.c(['today', 'by end of day', 'tomorrow'])}.\n\n{self.c(['Keep this between us for now.', 'Please keep this confidential.', 'Do not mention it to anyone yet, it is a surprise.'])}"
        elif kind == "wire":
            subj = self.c(["Urgent wire transfer", "Confidential - payment today", "Outstanding payment", "Request", "Transfer needed before 3pm"])
            main = f"I need you to process an urgent wire transfer of {self.money(8000, 90000, '$')} to a new {self.c(['vendor', 'partner', 'supplier', 'law firm'])} today. This is for a confidential {self.c(['acquisition', 'deal', 'settlement', 'project'])} so please do not discuss it with anyone. I am in meetings all day and can't talk, just reply by email and I will send the beneficiary details. Let me know once it is done."
        elif kind == "payroll":
            sender = f"{boss} <{self.slug(boss)}{self.c(['.personal', '', '.home'])}{self.num(3)}@{free}>"
            subj = self.c(["Change of bank account for salary", "Direct deposit update", "Payroll update", "Updating my bank details"])
            main = f"I recently changed banks and I need my direct deposit updated before the next pay date. Can you update it today? What details do you need from me? I'm {self.c(['travelling', 'out of the office', 'on leave'])} so I can't call or come by, please just handle this over email."
        elif kind == "vendor":
            vendor = self.c(COMPANIES)
            sender = f"Accounts Receivable <{self.c(['billing', 'accounts', 'ar', 'finance'])}@{self.bad_domain(vendor)}>"
            subj = self.c([f"RE: Invoice {self.num(5)} - updated remittance details", "Change of bank details", "Important: new payment instructions", f"Overdue invoice {self.num(5)}"])
            main = f"Please be advised that due to an ongoing {self.c(['audit', 'bank review', 'restructuring'])} our usual bank account is temporarily unable to receive payments. Kindly process invoice {self.num(5)} ({self.money(4000, 80000, '$')}) and all future payments to our new account below:\n\nBank: {self.c(['First Meridian', 'Union Trust', 'Atlantic Commerce Bank'])}\nAccount name: {self.c(['NW Holdings Ltd', 'Global Trade Partners', 'JM Consulting LLC'])}\nAccount number: {self.num(12)}\nRouting: {self.num(9)}\n\nPlease confirm once the transfer has been made today as this is now overdue."
            boss = self.name()
        elif kind == "available":
            subj = self.c(["Are you available?", "Quick question", "Available?", "Urgent", "Are you in the office"])
            main = f"{self.c(['Are you available?', 'Are you in the office today?', 'Do you have a moment?'])} I need you to handle something for me discreetly. I can't talk on the phone right now so reply here. {self.c(['Send me your mobile number.', 'What is your WhatsApp number?', 'It is time sensitive.'])}"
        elif kind == "w2":
            subj = self.c(["Employee records request", "Staff W-2 forms", "Need payroll list today"])
            main = f"I need a PDF copy of all employee {self.c(['W-2 forms', 'payslips', 'salary records and bank details', 'ID copies'])} for {self.r.randint(2023, 2026)} for a quick review. Send them to me by email {self.urgency()}."
        else:
            subj = self.c(["Invoice for payment", "Please pay this today", "FW: overdue invoice"])
            main = f"See the attached invoice from our {self.c(['consultants', 'lawyers', 'new supplier'])}. It should have been paid last week. Please pay it today by bank transfer and send me the confirmation. I approve it, no need for the usual paperwork."
        body = self.join(self.c(["Hi,", f"Hi {self.c(FIRST)},", f"{self.c(FIRST)},", "Hello,", "Good morning,"]), main,
                         self.c([boss.split()[0], f"{boss}\n{title}", f"Regards,\n{boss}", f"Thanks,\n{boss.split()[0]}", f"{boss}\n{title}, {company}"]),
                         self.maybe(self.c(["Sent from my iPhone", "Sent from my mobile device", "Sent from my iPad"]), 0.5))
        return sender, subj, body

    def phish_callback(self):
        brand = self.c(["Geek Squad", "Norton", "McAfee", "PayPal", "Microsoft", "Amazon", "Apple", "Best Buy", "Windows Defender", "Coinbase"])
        amount = self.money(199, 899, "$")
        phone = f"+1 ({self.r.randint(800, 888)}) {self.num(3)}-{self.num(4)}"
        subj = self.c([f"Invoice #{self.code(8)} - Your subscription has been renewed", f"Order confirmation: {brand} {self.c(['Total Protection', 'LifeLock', '360 Deluxe'])}", f"Your payment of {amount} was successful",
                       f"Thank you for your purchase", f"Receipt for your {brand} renewal", f"Auto-renewal notice #{self.num(7)}"])
        body = self.join(self.c(["Dear Customer,", "Hello,", "Dear User,"]),
                         f"Thank you for renewing your {brand} {self.c(['Total Protection', 'Security', 'Premium', 'Antivirus Plus'])} plan. {amount} has been charged to your {self.c(['card', 'account', 'bank account'])} and will appear on your statement within {self.c(['24', '48'])} hours.",
                         f"Invoice: {self.code(8)}\nPlan: {self.r.randint(1, 3)} Year {self.c(['Total Protection', 'Subscription', 'Plan'])}\nAmount: {amount}",
                         self.c([f"If you did not authorize this charge, call our {self.c(['cancellation', 'billing', 'refund'])} department immediately at {phone} to request a refund.",
                                 f"Didn't make this purchase? Contact our support team at {phone} {self.urgency()} to cancel and get a full refund.",
                                 f"To dispute this transaction call {phone}. Our agents are available 24/7."]),
                         f"{brand} {self.c(['Billing', 'Support', 'Team'])}")
        sender = f"{brand} {self.c(['Billing', 'Support', 'Orders'])} <{self.c(['billing', 'invoice', 'orders', 'receipt'])}.{self.c(['dept', 'team', 'desk'])}.{self.num(4)}@{self.c(['gmail.com', 'outlook.com', 'yahoo.com'])}>"
        return sender, subj, body

    def phish_doc(self):
        brand = self.c(["DocuSign", "SharePoint", "OneDrive", "Dropbox", "Adobe Sign", "Google Drive", "Microsoft Teams", "WeTransfer", "Zoom"])
        doc = self.c(["Q4 Settlement Agreement.pdf", "Salary Review 2026.xlsx", "Invoice_" + self.num(5) + ".pdf", "Payment Remittance.pdf", "Bonus Schedule.xlsx",
                      "Signed Contract.pdf", "Purchase Order " + self.num(4) + ".pdf", "Scanned document.pdf", "Meeting recording", "Voicemail_" + self.num(4) + ".wav"])
        hosting = self.c(["firebasestorage.googleapis.com/v0/b/" + self.code(8).lower() + ".appspot.com/o/index.html", self.code(8).lower() + ".web.app/login",
                          self.code(6).lower() + "-docs.pages.dev", "storage.googleapis.com/" + self.code(10).lower() + "/auth.html", self.code(7).lower() + ".blob.core.windows.net/doc/view.html"])
        url = self.c([self.bad_url(brand), "https://" + hosting])
        subj = self.c([f"Completed: Please review and sign - {doc}", f"{self.name()} shared \"{doc}\" with you", f"You have received a secure document", f"New voicemail ({self.r.randint(0, 2)}:{self.num(2)})",
                       f"You missed a scheduled meeting - recording available", f"Action required: document awaiting your signature", f"Scan from printer: {doc}", f"Remittance advice attached"])
        body = self.join(self.c([f"You have received a document to review and sign.", f"{self.name()} shared a file with you.", "A secure file has been sent to you.", "You received a new voice message.", "You missed a meeting hosted by the Managing Director."]),
                         doc,
                         self.c([f"REVIEW DOCUMENT: {url}", f"Open: {url}", f"View file: {url}", f"Listen / view: {url}", f"Open the attached file {doc.split('.')[0]}.html"]),
                         self.c(["Sign in with your work email and password to view this secure document.", "Enter your Office 365 credentials when prompted.", "This link will only work for the intended recipient. Log in with your email account to continue.",
                                 "For security, you will be asked to confirm your email password.", f"The file will be deleted in {self.c(['24', '48'])} hours."]),
                         self.maybe(f"This message was sent to you by {self.c(['Legal Dept', 'HR', 'Accounts'])} via {brand}.", 0.5))
        return self.bad_sender(brand, ""), subj, body

    def phish_money(self):
        kind = self.c(["refund", "crypto", "prize", "advance", "job", "extortion", "invest", "survey"])
        if kind == "refund":
            org = self.c(["Inland Revenue Department", "IRS", "HMRC", "Tax Office", "Revenue Service", "Social Security Administration", "Customs Department"])
            url = self.bad_url("refund")
            amount = self.money(120, 2400)
            sender = f"{org} <{self.c(['refunds', 'no-reply', 'tax', 'notice'])}@{self.bad_domain(self.c(['gov-refund', 'tax', 'revenue', 'irs']))}>"
            subj = self.c([f"You are eligible for a tax refund of {amount}", "Tax refund notification", "Pending refund - action required", f"Final reminder: claim your refund"])
            body = self.join("Dear Taxpayer,", f"After the last annual calculation of your fiscal activity we have determined that you are eligible to receive a tax refund of {amount}.",
                             f"To access your refund, click here and enter your {self.c(['bank card details', 'bank account and card number', 'debit card information'])}: {url}",
                             f"Please submit the refund request {self.urgency()}. A refund can be delayed for a variety of reasons, for example submitting invalid records or applying after the deadline.")
        elif kind == "crypto":
            brand = self.c(["MetaMask", "Coinbase", "Binance", "Trust Wallet", "Ledger", "Blockchain.com"])
            url = self.bad_url(brand)
            sender = self.bad_sender(brand, "Support")
            subj = self.c(["Wallet verification required - funds at risk", f"[{brand}] Withdrawal request received", "Your wallet will be suspended", f"Security update for your {brand} wallet"])
            body = self.join("Dear user,", f"Due to new {self.c(['KYC', 'security', 'regulatory'])} requirements all {brand} wallets must be verified. Unverified wallets will be suspended and {self.c(['funds may be lost', 'withdrawals will be disabled'])}.",
                             f"Verify your wallet by entering your {self.c(['12-word secret recovery phrase', 'seed phrase', 'private key', 'recovery phrase'])} here: {url}", f"Thank you,\n{brand} Team")
        elif kind == "prize":
            sender = f"{self.c(['Promotions Dept', 'Claims Agent', 'Lottery Board', 'Award Committee'])} <{self.c(['claims', 'winner', 'promo', 'award'])}{self.num(3)}@{self.c(['gmail.com', 'outlook.com', self.bad_domain('lottery')])}>"
            subj = self.c(["CONGRATULATIONS! You have won", "Your email has won a prize", f"You have been selected - {self.money(500, 5000)} gift card", "Winning notification!!!", "Claim your reward now"])
            body = self.join(self.c(["Dear Lucky Winner,", "Congratulations!", "Dear Beneficiary,"]),
                             f"Your email address was selected in our {self.c(['annual online', 'international', 'customer loyalty'])} draw and you have won {self.c([self.money(50000, 2000000, '$'), 'a brand new iPhone 16 Pro', 'a $1,000 gift card'])}.",
                             f"To claim your prize {self.c(['reply with your full name, address, phone number and bank details', 'pay the small processing fee of ' + self.money(20, 99) + ' at ' + self.bad_url('prize'), 'click here and complete the short form: ' + self.bad_url('reward')])}.",
                             f"Claims must be made {self.urgency()}.")
        elif kind == "advance":
            who = self.c(["Barrister", "Dr.", "Mrs.", "Mr.", "Engr.", "Prince"]) + " " + self.name()
            sender = f"{who} <{self.slug(who)}{self.num(2)}@{self.c(['gmail.com', 'yahoo.com', 'outlook.com', 'lawyer.com', 'mail.com'])}>"
            subj = self.c(["URGENT BUSINESS PROPOSAL", "Confidential", "Next of kin", "Please reply", "From the desk of " + who, "Partnership proposal", "Donation to you"])
            amount = self.money(2, 45, "USD $") + " million"
            body = self.join(self.c(["Dear Friend,", "Dear Beloved,", "Greetings,", "Dear Sir,"]),
                             self.c([f"I am {who}, personal attorney to my late client who died with his family in a car accident leaving behind the sum of {amount} in a security vault.",
                                     f"I am {who}, a banker with a reputable bank. I discovered an abandoned sum of {amount} belonging to a deceased customer with no next of kin.",
                                     f"I am {who}, a widow suffering from a long illness. I have decided to donate {amount} to you for charity work."]),
                             f"I am contacting you to {self.c(['stand as next of kin', 'partner with me', 'receive the funds on my behalf'])} so the money can be released to you. You will receive {self.c(['30', '40', '50'])}% of the total sum.",
                             "Kindly reply with your full name, telephone number and bank account for the transfer. This must remain strictly confidential.", f"Yours faithfully,\n{who}")
        elif kind == "job":
            sender = f"{self.c(['Hiring Manager', 'HR Recruitment', 'Dr. ' + self.name()])} <{self.c(['recruitment', 'hr.desk', 'jobs', 'hiring'])}{self.num(2)}@{self.c(['gmail.com', 'outlook.com', 'yahoo.com'])}>"
            subj = self.c([f"Part-time remote job offer - {self.money(400, 1200, '$')} weekly", "Work from home opportunity", "You have been shortlisted", "Personal assistant needed urgently", "Easy job for students"])
            body = self.join("Hello,", f"Your resume was selected for a part time {self.c(['personal assistant', 'data entry', 'mystery shopper', 'payment processing agent'])} position. You will earn {self.money(400, 1200, '$')} weekly working {self.r.randint(1, 3)} hours a day from home. No interview is needed.",
                             self.c(["We will send you a check to purchase office supplies, you deposit it and send the remaining balance to our vendor.",
                                     "You will receive payments into your bank account and forward them, keeping 10% as commission.",
                                     f"To secure your position a refundable registration fee of {self.money(20, 80, '$')} is required."]),
                             "To get started reply with your full name, address, mobile number and bank name.", f"Regards,\n{self.name()}")
        elif kind == "extortion":
            sender = f"{self.c(['Anonymous', 'Hacker', self.code(6), 'Your account'])} <{self.code(6).lower()}@{self.bad_domain('mail')}>"
            subj = self.c(["I know your password - read carefully", "Your account has been hacked", "You have been recorded", "Payment required", "Last warning"])
            body = self.join(f"I am aware that {self.code(8).lower()} is one of your passwords. I installed malware on a website you visited and recorded you through your webcam. I have also collected all your contacts.",
                             f"You have {self.c(['24', '48', '72'])} hours to send {self.money(500, 2500, '$')} in Bitcoin to the address below or I will send the video to all your contacts.",
                             f"BTC address: bc1q{self.code(38).lower()}", "Do not contact the police. The timer started when you opened this email.")
        elif kind == "invest":
            sender = f"{self.name()} <{self.c(['invest', 'trading', 'profit'])}{self.num(3)}@{self.c(['gmail.com', self.bad_domain('crypto')])}>"
            subj = self.c(["Double your Bitcoin in 24 hours", "Guaranteed 300% returns", "Exclusive investment opportunity", "How I make $5,000 a day"])
            body = self.join("Hello,", f"Our AI trading platform guarantees {self.c(['300%', '10x', '50% weekly'])} returns with zero risk. Thousands of members are already earning {self.money(1000, 9000, '$')} a day.",
                             f"Deposit as little as {self.money(100, 500, '$')} today and watch it grow. Spots are limited: {self.bad_url('invest')}", "Act now, this offer closes tonight.")
        else:
            brand = self.c(["Amazon", "Walmart", "Costco", "Shell", "Keells", "Tesco", "Apple"])
            sender = self.bad_sender(brand, "Rewards")
            subj = self.c([f"You've been chosen! Claim your {brand} reward", f"Your {brand} loyalty gift is waiting", "Answer 3 questions and get a free gift", f"{brand} customer survey - $100 reward"])
            body = self.join("Dear Customer,", f"You have been selected to take part in our short survey. As a thank you, you will receive an exclusive reward worth over {self.money(90, 500, '$')}.",
                             f"Start the survey: {self.bad_url(brand)}", f"Hurry, only {self.r.randint(2, 9)} rewards left. This offer expires {self.c(['today', 'in 10 minutes', 'tonight'])}. You only pay {self.money(1, 9, '$')} shipping.")
        return sender, subj, self.noise(body, 0.3)

    def phish_hr(self):
        company = self.c(COMPANIES)
        url = self.bad_url(self.c(["payroll", "hr-portal", "benefits", "staff"]))
        subj = self.c(["Mandatory: Confirm your direct deposit details before payroll runs", "Updated employee handbook - acknowledgement required", "Your salary increase letter", "Annual benefits enrolment closes today",
                       "Important: payroll system migration", f"{self.c(MONTHS)} payslip available", "Performance appraisal - action required"])
        body = self.join(self.c(["All staff,", "Dear Employee,", "Dear Colleague,", "Hello,"]),
                         self.c(["As part of our migration to the new payroll system every employee must re-validate their direct deposit and login details before Friday.",
                                 "Management has approved salary adjustments for this quarter. Log in with your company email and password to view your letter.",
                                 "All employees are required to review and sign the updated handbook. Sign in to acknowledge."]),
                         self.c([f"Validate here: {url}", f"Log in to view: {url}", f"Access the portal: {url}"]),
                         self.c(["Employees who do not complete validation will not receive this month's salary.", f"This must be completed {self.urgency()}.", "Failure to acknowledge will be reported to your line manager."]),
                         self.c(["Human Resources", "HR Department", f"{company} HR", "Payroll Team"]))
        sender = f"{self.c(['HR Department', 'Human Resources', 'Payroll', 'People Team'])} <{self.c(['hr', 'hr-notifications', 'payroll', 'noreply'])}@{self.bad_domain(self.c(['payroll', 'hr', 'staff', self.slug(company)]))}>"
        return sender, subj, body


LEGIT = ["legit_password_reset", "legit_otp", "legit_new_signin", "legit_order", "legit_receipt", "legit_bank", "legit_calendar",
         "legit_doc_share", "legit_dev_notification", "legit_newsletter", "legit_marketing", "legit_work", "legit_work",
         "legit_personal", "legit_misc", "legit_misc", "legit_misc", "legit_short", "legit_short", "legit_short"]
PHISH = ["phish_credential", "phish_credential", "phish_it", "phish_delivery", "phish_billing", "phish_bec", "phish_bec",
         "phish_callback", "phish_doc", "phish_money", "phish_money", "phish_hr", "phish_short", "phish_short"]


def generate(n: int, seed: int = 7, legit_share: float = 0.55):
    """Return a list of dict rows: sender, subject, body, label, kind."""
    gen = Gen(seed)
    rows = []
    for _ in range(n):
        legit = gen.r.random() < legit_share
        kind = gen.c(LEGIT if legit else PHISH)
        sender, subject, body = getattr(gen, kind)()
        rows.append({"sender": sender, "subject": subject, "body": body, "label": 0 if legit else 1, "kind": kind})
    return rows


if __name__ == "__main__":
    import pandas as pd

    ap = argparse.ArgumentParser()
    ap.add_argument("--n", type=int, default=12000)
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--out", default=str(Path(__file__).parent / "synth.parquet"))
    args = ap.parse_args()
    df = pd.DataFrame(generate(args.n, args.seed))
    df.to_parquet(args.out, index=False)
    print(df.groupby(["label", "kind"]).size())
    print(f"wrote {len(df)} rows -> {args.out}")
