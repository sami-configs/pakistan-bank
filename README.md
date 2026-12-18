# Pak Bank · Pakistan

Pak Bank is an educational banking simulation built with Flask. Use fictional details, a test PIN and an email address you control. No funds move and no real cards are issued.

## Pakistan edition

All balances, loan estimates, simulated card fees and transaction limits use Pakistani rupees (PKR). Existing numeric amounts are preserved without an exchange-rate conversion. Dates use Pakistan time (UTC+05:00). Mobile numbers can be entered as `0300 1234567` or `+92 300 1234567`. The PayPak and Visa options are simulations. Earlier domestic demo cards use the equivalent local tier without changing stored card numbers.

## 🚀 Features

- 👤 User registration and login
- 💸 Money transfer between accounts
- 💰 Deposit and withdrawal
- 📄 Mini statement and passbook
- 🔐 OTP and PIN verification
- 💳 Card verification
- 📊 Spending limits and statistics
- 🛑 Account lock/unlock
- 🔎 Search account details
- 📉 Loan management

---

## 🛠️ Technologies Used

- Python
- Flask
- HTML / CSS
- SQLite locally and PostgreSQL on Vercel

---

## Running locally on Windows

From the project folder in PowerShell, start the installed environment with

```powershell
.\.venv\Scripts\python.exe -m waitress --listen=127.0.0.1:5000 --threads=1 bankaccount:app
```

Open [Pak Bank](http://127.0.0.1:5000/) in your browser. Press Ctrl+C in the server terminal to stop it.

For a fresh checkout, install Python 3.12 and run these commands first.

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
if (!(Test-Path bankprivacy.env)) {
    .\.venv\Scripts\python.exe -c "import secrets; open('bankprivacy.env', 'x').write('SECRET_KEY=' + secrets.token_hex(32) + '\n')"
}
```

## Transactional email

The app loads private settings from `bankprivacy.env` in the project folder. Restart the server after changing them. Use [Hostinger SMTP](https://www.hostinger.com/support/1575756-how-to-get-email-account-configuration-details-for-hostinger-email/) with the following environment variables.

| Setting | Value |
| --- | --- |
| `SMTP_SERVER` | `smtp.hostinger.com` |
| `SMTP_PORT` | `465` with TLS |
| `EMAIL_USER` | Mailbox address |
| `EMAIL_PASS` | Mailbox password |
| `EMAIL_FROM` | Authorized sender email |
| `EMAIL_FROM_NAME` | Sender display name |

With SMTP configured, the local simulation sends real verification codes and notifications. Use only email addresses you control when testing. Keep the environment file out of version control.

## Admin credentials

Set `ADMIN_USERNAME` and `ADMIN_PASSWORD` in the private `bankprivacy.env` file to initialize an empty admin table. If either setting is absent, a new local database uses the interactive setup page. Once the admin exists, the app reads the account from the database and ignores the startup defaults.

Use [Change Admin](http://127.0.0.1:5000/admin/change_admin) with the current username, password and Admin Secret Number. Save the new number shown after each change. Remove or update the original credentials in the local environment file if you no longer want to use them for fresh databases.

## Vercel

Import this repository with the Flask preset. The entry point is `app.py`. Assets live in `public/static`. Set the mail variables above and the following variables in the production environment before deploying.

- `DATABASE_URL` for a dedicated PostgreSQL database with TLS enabled
- `SECRET_KEY` generated independently for production with `python -c "import secrets; print(secrets.token_hex(32))"`
- `ADMIN_USERNAME`, `ADMIN_PASSWORD` and a six-digit `ADMIN_SECRET_NUMBER` for initial setup

The first request creates the schema and the first administrator. The hosted app disables interactive admin setup. Give previews their own environment and database if needed. Keep private files, credentials, and SQLite databases out of Git. Use only for demonstrations with test data.
