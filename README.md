# Phish-Hawk

Paste or upload a suspicious email and see whether it is phishing, with the exact words, links and
sender details that give it away highlighted in the message itself.

![A phishing email marked up by Phish-Hawk](docs/report.png)

This repository is the web app. The detection runs in its companion service,
**[Phish-Hawk AI](https://github.com/lochana-dahanayake/phish-hawk-AI)**, which must be running too.

```
Browser ──> Spring Boot (this repo, :8080) ──> Phish-Hawk AI (Python, :5000)
            page, uploads, limits, errors        parsing, AI model, rules, attachments, lookups
```

## What it does

- **Marks up the email.** Suspicious phrases are highlighted in place, each tied to a finding that explains it.
- **Checks who really sent it.** Look-alike domains, brands on the wrong domain, and SPF / DKIM / DMARC results that
  actually match the From address.
- **Shows where links go**, including links hidden behind redirects, QR codes, PDFs and attached web pages.
- **Reads `.eml`, Outlook `.msg`, `.pdf` and `.txt`**, or pasted text.
- **Says what to do next**, including when you have already clicked.

## Run it

You need Java 17 or newer, and [Phish-Hawk AI](https://github.com/lochana-dahanayake/phish-hawk-AI) set up in a
folder next to this one named `Phish-Hawk-AI`.

```powershell
.\run.ps1                 # starts both; open http://localhost:8080
.\run.ps1 -Port 8090      # if 8080 is taken
```

On macOS or Linux, start each part yourself: `python api.py` in the engine's folder, then `./mvnw spring-boot:run` here.

## Settings

| Property or environment variable | Default | Meaning |
|---|---|---|
| `PHISHHAWK_AI_URL` | `http://127.0.0.1:5000` | Where the engine listens |
| `phishhawk.ai.read-timeout` | `30s` | How long to wait for an analysis |
| `spring.servlet.multipart.max-file-size` | `10MB` | Largest upload accepted |

## API

| Method | Path | Body |
|---|---|---|
| `POST` | `/api/v1/analyze/email-content?online=true` | `text/plain`: email source or message text |
| `POST` | `/api/v1/analyze/email?online=true` | multipart, field `emailFile` |
| `GET`  | `/api/v1/status` | none; reports engine health |

`online=false` skips outside lookups (domain age, DNS, phishing lists). Errors come back as `{"error": "..."}` with
400 (unreadable input), 413 (too large) or 503 (engine not running).

## Privacy and safety

- Emails are not stored on the server. The list of recent checks lives in the browser tab and disappears when it closes.
- Online lookups send only the domains and links found in the email, never its text. They can be switched off on the page.
- An analysed email is hostile input. The page writes it as plain text only, links are shown in a form that can't be
  clicked, and a strict Content-Security-Policy blocks scripts and requests to other sites.
- A verdict is an estimate, not a guarantee.

## Tests

```
./mvnw test
```

## History

[Version 1](https://github.com/lochana-dahanayake/Phish-Hawk) compared emails with a list of keywords. It flagged too much
normal mail, which is why this version judges wording with a trained model and checks senders and links separately.

The typeface is [Atkinson Hyperlegible Next](https://www.brailleinstitute.org/freefont/) (SIL Open Font License), chosen because
its `1`, `l` and `I` cannot be confused, which is exactly the trick look-alike domains rely on.
