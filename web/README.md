# Phish-Hawk web app

The page people use, and a small API in front of the [engine](../engine/README.md). Spring Boot, with plain HTML, CSS and
JavaScript. To run everything, see the [main README](../README.md).

## Settings

| Property or environment variable | Default | Meaning |
|---|---|---|
| `PHISHHAWK_AI_URL` | `http://127.0.0.1:5000` | Where the engine listens |
| `phishhawk.ai.read-timeout` | `30s` | How long to wait for an analysis |
| `phishhawk.max-parallel` | `4` | Emails checked at the same time (the container uses 1) |
| `phishhawk.requests-per-minute` | `0` | Checks one visitor may start per minute, 0 for no limit (the container uses 10) |
| `spring.servlet.multipart.max-file-size` | `10MB` | Largest upload accepted |

## API

| Method | Path | Body |
|---|---|---|
| `POST` | `/api/v1/analyze/email-content?online=true` | `text/plain`: email source or message text |
| `POST` | `/api/v1/analyze/email?online=true` | multipart, field `emailFile` |
| `GET`  | `/api/v1/status` | none; reports engine health |

`online=false` skips outside lookups (domain age, DNS, phishing lists). Errors come back as `{"error": "..."}` with
400 (unreadable input), 413 (too large), 429 (too many requests) or 503 (engine not running, or busy).

## Tests

```
./mvnw test
```

The typeface is [Atkinson Hyperlegible Next](https://www.brailleinstitute.org/freefont/) (SIL Open Font License), chosen because
its `1`, `l` and `I` cannot be confused, which is exactly the trick look-alike domains rely on.
