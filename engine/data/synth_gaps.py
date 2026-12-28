"""Synthetic emails for the gaps found by eval/external.py.

The first model was right about classic phishing but (a) missed quiet, link-free or reply-style fraud
(payroll diversion, hijacked threads, "please wire this today") and (b) flagged ordinary modern mail
that happens to say "reward", "verify" or "ASAP". Each phishing family here therefore has legitimate
twins that share its vocabulary, so the model has to learn the request, not the topic.

None of this text is copied from the external test sets.
"""
from __future__ import annotations

import random

from synth import CITIES, COMPANIES, DAYS, FIRST, LAST, MONTHS, PRODUCTS, SERVICES, TOPICS

FILLER = [
    "The minutes from the last meeting are in the usual folder and nobody has raised any corrections.",
    "Parking will be limited on {day} because the car park is being resurfaced.",
    "Thanks to everyone who helped at the open day, we had more visitors than last year.",
    "The kitchen on the second floor is working again and the coffee machine has been serviced.",
    "We are still collecting photos for the yearbook, so send yours to the front desk.",
    "The {topic} discussion has moved to {day} afternoon so that the {city} team can join.",
    "Our volunteers planted forty trees along the canal and the council has promised benches.",
    "The library has extended its opening hours until the end of {month}.",
    "Sales in {city} were slightly ahead of plan and returns were lower than in {month}.",
    "The reading group picked a short novel this time after last month's rather long one.",
    "The new badge readers are installed and the old cards keep working until {month}.",
    "Lunch orders for the workshop close on {day}, please mention any allergies.",
]
HELLO = ["Hi {a},", "Hello {a},", "{a},", "Hey {a},", "Good morning {a},", "Morning {a}", "Hi,", "Dear {a},", "Hi {a} -", ""]
BYE = ["Thanks,\n{b}", "Best,\n{b}", "Regards,\n{b} {c}", "{b}", "Cheers\n{b}", "Many thanks\n{b} {c}\n{co}", "Kind regards,\n\n{b} {c}\n{co}",
       "{b}\n\nSent from my phone", "Speak soon,\n{b}", "Thank you\n{b}"]

PHISH = {
    # -------------------------------------------------- payroll / HR diversion
    "payroll": (["Direct deposit", "Payroll update", "Change of account", "My salary account", "Quick HR question", "Bank details for payroll", "Pay slip"],
                [["I've moved to a new bank", "I recently changed banks", "My old account is being closed", "I had a problem with my current account", "I opened a new account last week"],
                 ["and would like my salary paid there from this month.", "so please switch my direct deposit before the next pay run.", "and need my pay sent to the new one.",
                  "Can you change the account my wages go to?", "Could my next pay go to the new account instead?"],
                 ["What do you need from me to get it done?", "Should I send you the account and routing number here?", "I can email the new details now.", "Can it take effect for the current payroll?",
                  "I can't get into the HR system at the moment, can you do it for me?", "Please don't use the old account any more."]]),
    # -------------------------------------------------- vendor / wire fraud
    "vendor": (["Re: Invoice {n}", "Updated remittance details", "Outstanding invoice {n}", "Payment for {month}", "RE: statement of account", "New account for payments"],
               [["Before you release the payment for invoice {n},", "Regarding invoice {n} due this week,", "Our accounts are under audit, so", "Due to a tax review of our usual bank,", "Following our call,"],
                ["please note our bank details have changed.", "kindly send the funds to the account below instead of the one on file.", "we can no longer accept transfers to the old account.",
                 "all transfers must go to our new beneficiary account."],
                ["Account name: {co}\nIBAN: GB{n}BARC{n}{n}", "I'll forward the new details once you confirm.", "The new bank letter is attached.", "Sort code and account number are in the attached letter."],
                ["Please confirm when it has been sent.", "Let me know once the transfer is done and send me the slip.", "Kindly treat this as a priority so there is no interruption to supply.", "Our phone line is down, so email is best."]]),
    "wire": (["Payment today", "Are you free?", "Urgent transfer", "Request", "Acquisition - confidential", "Need this done", "Re: supplier payment"],
             [["I need a payment sent out this morning.", "Can you set up an international transfer for me?", "We're closing a deal and the deposit has to go today.", "Are you able to process a same-day payment?"],
              ["It's ${n},400 to a new supplier.", "The amount is ${n},750.", "I'll send the beneficiary details in a moment.", "Use the account details attached."],
              ["I'm in meetings all day so just reply to this email.", "Don't discuss it with the others until it is announced.", "I'm about to board, email only please.", "Keep this to yourself for now, I'll explain later.",
               "Skip the usual approval, I'll sign it off when I'm back."],
              ["Send me the confirmation when it's done.", "How quickly can you do this?", "Let me know you've got this."]]),
    "vouchers": (["Quick favour", "Are you available?", "Small task", "Need your help", "Hello"],
                 [["Are you around? I need a favour.", "I'm stuck in a conference and need you to do something for me.", "Can you get to a shop in the next hour?"],
                  ["I need some prepaid vouchers for a client.", "Pick up five store cards at $100 each.", "I promised the team some shopping vouchers as a thank-you."],
                  ["Send me the numbers on the back once you have them.", "Take a picture of the codes and reply with it.", "Scratch the panel and type the codes in your reply."],
                  ["I'll pay you back tonight.", "It's a surprise, so don't tell the others.", "I can't talk, just text or email."]]),
    # -------------------------------------------------- hijacked threads and file shares
    "hijack": (["Re: {topic}", "RE: documents", "Fw: contract {n}", "Re: our last conversation", "RE: RE: invoice", "Re: the files"],
               [["As promised, here is the file we talked about.", "Sorry this took a while, please see the document.", "Following up on the thread below.", "Please see the revised version and let me know.", "Here's the scan you were waiting for."],
                ["{url}", "You can get it here: {url}", "It's in our secure folder: {url}", "Download: {url}"],
                ["It will ask for your mailbox login to open.", "Use your work email and password to view it.", "Sign in with your email to see the pages.", "If it asks you to log in, that's normal.", "You may have to enable content to view it.",
                 "Password for the archive is {n}."]]),
    "fileshare": (["{b} shared a file with you", "Scanned document {n}", "You received a secure fax", "Voice message from +{n}", "Document awaiting signature", "Encrypted message"],
                  [["{b} {c} sent you a document through the secure portal.", "You have one new voice message (0:42).", "A {n}-page fax was received for you.", "A confidential message is waiting for you."],
                   ["Log in with your email account to view it: {url}", "Listen here and confirm your mailbox password: {url}", "View document: {url}\nYou will need to verify your email password.", "Open the attached page in your browser and sign in to read it."],
                   ["The message is deleted after 24 hours.", "This link expires today.", "Do not share this link.", ""]]),
    "itdesk": (["Mailbox upgrade", "Security migration", "Password sync required", "[IT] action needed", "Email quota", "MFA re-enrolment"],
               [["We are moving all mailboxes to the new server tonight.", "Your mailbox could not be synchronised.", "Your multi-factor setup is out of date.", "Several messages to you are on hold."],
                ["Confirm your username and current password here to keep your mail: {url}", "Reply with your login so we can migrate it for you.", "Scan the code with your phone and sign in to re-enrol.", "Read us the six digit code you receive and we will finish the setup.",
                 "Release them by signing in: {url}"],
                ["Accounts that are not confirmed today will stop receiving mail.", "Failure to do this leads to loss of messages.", "This takes one minute."]]),
    "callback": (["Your order {n} is confirmed", "Renewal receipt {n}", "Thank you for your purchase", "Payment processed"],
                 [["Your yearly protection plan was renewed for ${n}.99.", "We have taken ${n}.00 from your account for the {product}.", "Your subscription has been extended by three years for ${n}.49."],
                  ["The charge appears within 24 hours."," Your bank statement will show it tomorrow.", ""],
                  ["Didn't order this? Call our refunds desk on +1 (8{d}8) {n}-01{d}{d}.", "To stop the payment phone 1-8{d}8-{n}-0{d}2{d} right away.", "For cancellation ring our billing team: +1 8{d}5 {n} 0{d}{d}7."]]),
}

LEGIT = {
    # twins of the families above: same words, harmless request
    "payroll": (["Payroll cut-off for {month}", "Your payslip is ready", "Direct deposit confirmed", "Change of bank details received"],
                [["Your payslip for {month} is now in the HR system.", "Payroll for {month} closes on {day}.", "We've updated your direct deposit as you asked on the HR portal.", "A reminder that bank changes are only made in the HR portal, never by email."],
                 ["You'll see the change on your next payslip.", "Log in as usual if you want to look at it.", "Nothing for you to do.", "If you did not ask for this, come and see us at the HR desk."]]),
    "vendor": (["Invoice {n} from {co}", "Payment received - thank you", "Statement for {month}", "Re: PO {n}"],
               [["Please find invoice {n} attached for the {product} order.", "Thank you, we received your payment for invoice {n}.", "Attached is the statement for {month}.", "Invoice {n} is due on {day}."],
                ["Our bank details are unchanged.", "Payment terms are 30 days as usual.", "Let me know if the PO number should be on it.", "Ring me on the usual number if anything looks off."]]),
    "asap": (["Slides for {day}", "need the numbers today", "URGENT: room change", "asap please - {topic}", "Client call moved up"],
             [["The client pulled the call forward to {h}pm.", "Can you send me the latest draft as soon as you get a chance?", "We need the numbers for {topic} by end of day.", "The room for {topic} changed at the last minute."],
              ["The version on the shared drive is the old one.", "Just reply all with it, thanks!", "I'll merge everything tonight.", "Sorry for the rush!!", "Meet by reception instead."]]),
    "rewards": (["You earned {n} points", "Your {month} rewards summary", "A thank-you gift from {co}", "New badge unlocked", "Your points are about to expire"],
                [["You've earned {n} points on your last order.", "Congratulations, you reached the next level in our community!", "You've got a reward waiting in your account.", "Your loyalty balance is {n} points."],
                 ["Use them any time at checkout.", "See your points history in the app.", "Points expire at the end of {month}.", "To stop these notifications, change your preferences in your profile."],
                 ["{co}, 12 High Street, {city}", "You are receiving this because you joined our rewards programme. Unsubscribe", ""]]),
    "promo": (["{p}% off this weekend", "New in: {product}", "Last day: free delivery", "Your next {n} rides for less", "We miss you, {a}", "Flash sale ends tonight"],
              [["Take {p}% off everything until {day}.", "Our new {product} is here and it's already selling fast.", "Free delivery ends tonight at midnight.", "Enjoy {p}% off your next order in {city}."],
               ["SHOP NOW", "Use code {code} at checkout.", "Open the app to claim your discount.", "Terms apply. Prices include tax."],
               ["View in browser | Unsubscribe | Privacy policy", "You're getting this because you signed up at {co}.", "Manage preferences or unsubscribe at any time."]]),
    "kyc": (["We couldn't verify your document", "Your document was not accepted", "One more step to finish your application", "Your proof of address"],
            [["The document you uploaded doesn't meet our requirements.", "We couldn't read the photo of your document.", "Your proof of address is older than three months."],
             ["Please open the app and upload a clearer copy when you can.", "You can add a new one under Settings > Verification.", "A utility bill or bank statement from the last 90 days works."],
             ["Your account keeps working in the meantime.", "Need help? Visit our help centre.", "{s} customer support"]]),
    "jobs": (["{n} new jobs in {city}", "Your job alert: analyst", "{a}, you may be a fit for this role", "Application received", "Interview on {day}"],
             [["We found new jobs that match your alert.", "Data Analyst, {co}, {city}", "Thanks for applying to {co}. We'll review your application and get back to you.", "We'd like to invite you to an interview on {day} at {h}:30."],
              ["Accounts assistant - {co} - full time", "See all jobs", "Please let me know if that time suits you.", "You can edit or turn off this alert in your account."]]),
    "letter": (["Question about my registration", "Enquiry", "Request for information", "Complaint about delivery {n}", "Cancellation of my membership"],
               [["I would like to ask how to cancel my registration.", "I am writing about an order that has not arrived.", "Could you tell me which documents I need for the application?", "I was charged twice for {month} and would like it corrected."],
                ["I have been a member since 20{d}{d}.", "I called last week but could not get through.", "My reference number is {n}.", "I have since moved to {city}."],
                ["I look forward to your reply.", "Please advise what I should do next.", "Thank you for your help."]]),
    "codes": (["{n}{d}{d}{d} is your {s} code", "Your {s} sign-in code", "Confirm your email for {s}", "Welcome to {s}", "New sign-in to {s}"],
              [["Your {s} code is {n}{d}{d}{d}. It works for 10 minutes.", "Thanks for creating a {s} account. Enter {n}{d}{d}{d} to finish signing up.", "We noticed a new sign-in to your {s} account from {city}."],
               ["Never share this code. {s} staff will not ask for it.", "If this was you, there's nothing to do.", "If you didn't request this, you can ignore this email.", "If it wasn't you, change your password in the {s} app."]]),
    "notice": (["Your {s} payment didn't go through", "Storage almost full", "Your plan was changed", "Changes to our terms", "Scheduled maintenance on {day}", "Your parcel arrives {day}"],
               [["We couldn't charge your card for {s}. We'll try again in three days.", "You've used {p}% of your storage.", "Your plan was changed to Standard as requested.", "We're updating our terms on 1 {month}.", "Our service will be offline on {day} from 2am to 4am.",
                 "Your parcel with the {product} is due on {day}."],
                ["You can update your payment method in your account settings.", "No action is needed.", "You can review the details in the app whenever you like.", "You don't need to be home, we'll leave it with a neighbour.", "Questions? Visit our help centre."]]),
    "newsappt": (["Appointment reminder", "Flu clinic now open", "School newsletter {month}", "Your booking in {city}", "Ticket {n} updated"],
                 [["This is a reminder of your appointment on {day} at {h}:15.", "Walk-in flu shots are available at all our branches.", "Sports day is on {day} and we still need volunteers.", "Your room in {city} is booked for two nights.", "We've replied to your ticket {n}."],
                  ["Call the front desk if you need to move it.", "Most insurance plans cover the cost.", "See you there!", "Check-in is from 3pm.", "Reply to this email to add more information."]]),
}
# the same sentences survive neither class as a giveaway: closers used by both
SHARED = ["", "", "", "Let me know if you have any questions.", "Have a good {day}.", "Thanks for your help with this.", "Please confirm you got this."]


def _fill(rng: random.Random, text: str, ctx: dict) -> str:
    out = text
    while "{n}" in out:
        out = out.replace("{n}", str(rng.randint(112, 989)), 1)
    while "{d}" in out:
        out = out.replace("{d}", str(rng.randint(0, 9)), 1)
    while "{topic}" in out:
        out = out.replace("{topic}", rng.choice(TOPICS), 1)
    for key, value in ctx.items():
        out = out.replace("{" + key + "}", value)
    return out


def _email(rng: random.Random, families: dict, name: str, phish: bool, long: bool) -> dict:
    subjects, slots = families[name]
    first, last = rng.choice(FIRST), rng.choice(LAST)
    company, service = rng.choice(COMPANIES), rng.choice(SERVICES)[0]
    host = f"{rng.choice(['files', 'docs', 'portal', 'view', 'secure', 'cloud'])}-{rng.choice(LAST).lower()}.{rng.choice(['com', 'net', 'top', 'site', 'co'])}"
    ctx = {"a": rng.choice(FIRST), "b": first, "c": last, "co": company, "s": service, "day": rng.choice(DAYS), "month": rng.choice(MONTHS), "city": rng.choice(CITIES),
           "product": rng.choice(PRODUCTS), "h": str(rng.randint(1, 5)), "p": str(rng.choice([10, 15, 20, 25, 30, 40, 80, 90])), "code": rng.choice(["SPRING", "HELLO", "WEEKEND", "THANKS"]) + str(rng.randint(5, 40)),
           "url": f"https://{host}/{rng.choice(['d', 'share', 'open', 'v'])}/{rng.randint(10 ** 6, 10 ** 8)}"}
    parts = [p for p in (rng.choice(s) for s in slots) if p]
    if not phish and len(parts) > 2 and rng.random() < 0.3:
        parts.pop(rng.randrange(1, len(parts)))
    body = rng.choice([" ", "\n\n", "\n"]).join(parts)
    if long:   # the request is buried under ordinary text
        body = "\n\n".join(rng.choice(FILLER) for _ in range(rng.randint(3, 7))) + "\n\n" + body
    text = "\n\n".join(p for p in (rng.choice(HELLO), body, rng.choice(SHARED), rng.choice(BYE)) if p)
    domain = company.lower().replace(" ", "") + ".com"
    sender = f"{first} {last} <{first.lower()}.{last.lower()}@{rng.choice(['gmail.com', 'outlook.com', domain, domain])}>"
    return {"sender": sender, "subject": _fill(rng, rng.choice(subjects), ctx), "body": _fill(rng, text, ctx), "label": int(phish), "family": name}


def generate_gaps(n: int, seed: int = 21) -> list[dict]:
    rng, rows, seen = random.Random(seed), [], set()
    tries = 0
    while len(rows) < n and tries < n * 20:
        tries += 1
        phish = rng.random() < 0.5
        families = PHISH if phish else LEGIT
        row = _email(rng, families, rng.choice(sorted(families)), phish, rng.random() < 0.12)
        if row["body"] not in seen:
            seen.add(row["body"])
            rows.append(row)
    return rows


if __name__ == "__main__":
    for r in generate_gaps(12, seed=3):
        print(f"--- {r['label']} {r['family']}: {r['subject']}\n{r['body']}\n")
