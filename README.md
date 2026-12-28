# Phish-Hawk

[![tests](https://github.com/lochana-dahanayake/phish-hawk/actions/workflows/tests.yml/badge.svg)](https://github.com/lochana-dahanayake/phish-hawk/actions/workflows/tests.yml)

Paste or upload a suspicious email and see whether it is phishing, with the exact words, links and
sender details that give it away highlighted in the message itself.

**Try it: [phish-hawk.onrender.com](https://phish-hawk.onrender.com)** (free hosting, so the first visit can take a minute or so to wake it up)

![A phishing email marked up by Phish-Hawk](docs/report.png)

## What it does

- **Marks up the email.** Suspicious phrases are highlighted in place, each tied to a finding that explains it.
- **Checks who really sent it.** Look-alike domains, brands on the wrong domain, and SPF / DKIM / DMARC results that
  actually match the From address.
- **Shows where links go**, including links hidden behind redirects, QR codes, PDFs and attached web pages.
- **Reads `.eml`, Outlook `.msg`, `.pdf` and `.txt`**, or pasted text.
- **Says what to do next**, including when you have already clicked.

## How it fits together

```
Browser ──> web/  Java, Spring Boot (:8080) ──> engine/  Python, FastAPI (:5000)
            page, uploads, limits, errors        AI model, rules, links, attachments, lookups
```

| Folder | What it is |
|---|---|
| [`engine/`](engine/README.md) | The detection: a fine-tuned language model combined with sender, link and attachment checks. Its README covers how it decides, **measured accuracy**, training and known limits. |
| [`web/`](web/README.md) | The web app and its API. |

They are separate programs because the detection needs Python's machine-learning libraries, and live in one repository
because neither is useful without the other.

## Run it

You need Java 17 or newer and Python 3.11 or newer.

**Once**, to set up the engine:

```
cd engine
python -m venv .venv
.venv\Scripts\activate             # macOS / Linux: source .venv/bin/activate
pip install -r requirements.txt
python download_models.py          # trained models, 93 MB, checksum-verified
```

**Every time**, from the main folder:

```powershell
.\run.ps1                 # starts both; open http://localhost:8080
.\run.ps1 -Port 8090      # if 8080 is taken
```

On macOS or Linux, start each part yourself: `python api.py` in `engine/`, then `./mvnw spring-boot:run` in `web/`.

## Host it

The [`Dockerfile`](Dockerfile) packs both parts into one container that runs in 512 MB of memory; only the web app is reachable.
It was tested with the limits of Render's free plan: create a Web Service from this repository and choose Docker.

```
docker build -t phish-hawk .
docker run -p 8080:8080 --memory 512m phish-hawk
```

## Privacy and safety

- Emails are not stored on the server. The list of recent checks lives in the browser tab and disappears when it closes.
- Online lookups send only the domains and links found in the email, never its text. They can be switched off on the page.
- An analysed email is hostile input. The page writes it as plain text only, links are shown in a form that can't be
  clicked, and a strict Content-Security-Policy blocks scripts and requests to other sites.
- A verdict is an estimate, not a guarantee.

## History

[Version 1](https://github.com/lochana-dahanayake/phish-hawk-v1) compared emails with a list of keywords. It flagged too much
normal mail, which is why this version judges wording with a trained model and checks senders and links separately.
Until version 3.1 the engine lived in its own repository,
[phish-hawk-AI](https://github.com/lochana-dahanayake/phish-hawk-AI); its history was merged into this one.
