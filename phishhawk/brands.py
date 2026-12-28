"""Brands that phishers commonly impersonate, and the domains those brands really send from.

Used for impersonation checks: an email or link that *names* a brand but does not come
from one of its domains is a strong phishing signal. Keys are the names matched (lower
case, whole word) in display names, subjects and hostnames.
"""

BRANDS = {
    "paypal": ["paypal.com", "paypal.me"],
    "microsoft": ["microsoft.com", "microsoftonline.com", "office.com", "office365.com", "live.com",
                  "outlook.com", "sharepoint.com", "onedrive.com", "azure.com", "windows.com", "msn.com"],
    "office 365": ["microsoft.com", "office.com", "office365.com", "microsoftonline.com"],
    "outlook": ["outlook.com", "microsoft.com", "live.com", "office.com"],
    "sharepoint": ["sharepoint.com", "microsoft.com", "sharepointonline.com"],
    "onedrive": ["onedrive.com", "microsoft.com", "live.com", "sharepoint.com"],
    "apple": ["apple.com", "icloud.com", "me.com"],
    "icloud": ["icloud.com", "apple.com"],
    "google": ["google.com", "gmail.com", "youtube.com", "googlemail.com", "goo.gl", "withgoogle.com"],
    "gmail": ["google.com", "gmail.com"],
    "amazon": ["amazon.com", "amazon.co.uk", "amazon.de", "amazon.in", "amazon.ca", "amazon.com.au",
               "amazon.co.jp", "amazon.fr", "amazon.es", "amazon.it", "amazonaws.com", "amazon.sg"],
    "netflix": ["netflix.com"],
    "facebook": ["facebook.com", "facebookmail.com", "fb.com", "meta.com"],
    "instagram": ["instagram.com", "facebookmail.com"],
    "whatsapp": ["whatsapp.com"],
    "linkedin": ["linkedin.com"],
    "twitter": ["twitter.com", "x.com"],
    "dropbox": ["dropbox.com", "dropboxmail.com"],
    "docusign": ["docusign.com", "docusign.net"],
    "adobe": ["adobe.com"],
    "zoom": ["zoom.us", "zoom.com"],
    "slack": ["slack.com"],
    "github": ["github.com"],
    "spotify": ["spotify.com"],
    "dhl": ["dhl.com", "dhl.de", "dhl.co.uk"],
    "fedex": ["fedex.com"],
    "ups": ["ups.com"],
    "usps": ["usps.com"],
    "royal mail": ["royalmail.com"],
    "chase": ["chase.com", "jpmorgan.com"],
    "wells fargo": ["wellsfargo.com"],
    "bank of america": ["bankofamerica.com", "bofa.com"],
    "citibank": ["citi.com", "citibank.com"],
    "hsbc": ["hsbc.com", "hsbc.co.uk", "hsbc.lk"],
    "barclays": ["barclays.co.uk", "barclays.com"],
    "american express": ["americanexpress.com", "aexp.com"],
    "visa": ["visa.com"],
    "mastercard": ["mastercard.com"],
    "stripe": ["stripe.com"],
    "wise": ["wise.com", "transferwise.com"],
    "coinbase": ["coinbase.com"],
    "binance": ["binance.com"],
    "metamask": ["metamask.io"],
    "ebay": ["ebay.com", "ebay.co.uk"],
    "walmart": ["walmart.com"],
    "aliexpress": ["aliexpress.com"],
    "steam": ["steampowered.com", "steamcommunity.com"],
    "discord": ["discord.com", "discordapp.com"],
    "telegram": ["telegram.org"],
    "tiktok": ["tiktok.com"],
    "yahoo": ["yahoo.com", "yahoo.co.uk"],
    "norton": ["norton.com", "nortonlifelock.com", "gendigital.com"],
    "mcafee": ["mcafee.com"],
    "geek squad": ["bestbuy.com", "geeksquad.com"],
    "irs": ["irs.gov"],
    "hmrc": ["gov.uk"],
    "commercial bank": ["combank.lk", "combank.net"],
    "sampath bank": ["sampath.lk"],
    "bank of ceylon": ["boc.lk"],
    "dialog": ["dialog.lk"],
}

# Mailbox providers anyone can register at. A "company" or "brand" writing from one is suspect.
FREEMAIL = {
    "gmail.com", "googlemail.com", "yahoo.com", "yahoo.co.uk", "ymail.com", "outlook.com", "hotmail.com",
    "live.com", "msn.com", "aol.com", "icloud.com", "me.com", "mail.com", "gmx.com", "gmx.net",
    "protonmail.com", "proton.me", "zoho.com", "yandex.com", "yandex.ru", "mail.ru", "tutanota.com",
    "inbox.com", "fastmail.com", "qq.com", "163.com", "rediffmail.com",
}

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly", "cutt.ly",
    "shorturl.at", "rb.gy", "t.ly", "tiny.cc", "bitly.ws", "s.id", "lnkd.in", "v.gd", "qr.ae", "shorte.st",
    "adf.ly", "bl.ink", "clck.ru", "urlz.fr", "linktr.ee",
}

# Free hosting / storage / form builders that let anyone publish a page under a trusted name.
FREE_HOSTING = {
    "firebasestorage.googleapis.com", "storage.googleapis.com", "web.app", "firebaseapp.com",
    "appspot.com", "herokuapp.com", "netlify.app", "vercel.app", "pages.dev", "workers.dev",
    "github.io", "gitlab.io", "glitch.me", "repl.co", "replit.app", "weebly.com", "wixsite.com",
    "blogspot.com", "000webhostapp.com", "blob.core.windows.net", "web.core.windows.net",
    "azurewebsites.net", "s3.amazonaws.com", "r2.dev", "ipfs.io", "duckdns.org", "ngrok.io",
    "ngrok-free.app", "forms.gle", "jotform.com", "typeform.com", "sites.google.com", "square.site",
    "godaddysites.com", "webflow.io", "framer.app", "surge.sh", "onrender.com", "fly.dev", "trycloudflare.com",
}

# TLDs with a far higher share of abuse than of legitimate senders (Spamhaus / Interisle reports).
SUSPICIOUS_TLDS = {
    "top", "xyz", "click", "link", "work", "live", "shop", "online", "site", "support", "info", "icu",
    "cc", "tk", "ml", "ga", "cf", "gq", "buzz", "rest", "cam", "monster", "quest", "cfd", "sbs", "bond",
    "zip", "mov", "country", "stream", "download", "loan", "men", "win", "bid", "review", "party",
    "date", "racing", "accountant", "science", "kim", "fit", "cyou", "lol", "pw", "center", "help",
    "vip", "club", "website", "space", "fun", "store", "today", "world", "press", "host", "pro",
}

RISKY_ATTACHMENT_EXT = {
    "html", "htm", "shtml", "svg", "exe", "scr", "js", "jse", "vbs", "vbe", "wsf", "hta", "bat", "cmd",
    "ps1", "lnk", "iso", "img", "jar", "msi", "docm", "xlsm", "pptm", "xlsb", "one", "chm", "ace", "rar",
    "7z", "zip", "cab", "apk",
}


def brand_domains():
    """All legitimate brand domains (used to recognise well-known senders)."""
    return {d for domains in BRANDS.values() for d in domains}
