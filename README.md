# Passive Web Security Scanner

A web app that checks a website's security headers and gives it a graded
report. Enter a site address and it returns a score, a letter grade, and a
list of passed and failed checks, with a suggested fix for each failure.

It only makes a normal request and reads the response. It does not attack
or probe the site.

## What it checks

The scanner runs 11 passive checks:

- **Security headers:** Strict-Transport-Security (HSTS), Content-Security-Policy,
  X-Content-Type-Options, X-Frame-Options, Referrer-Policy, Permissions-Policy
- **Information leaks:** server and framework details exposed in headers
- **HTTPS:** whether the site ends up on an encrypted connection
- **Cookie flags:** Secure, HttpOnly and SameSite settings
- **Exposed files:** whether sensitive paths such as `/.git/config` and `/.env`
  are publicly reachable
- **SSL/TLS certificate:** whether it is valid and how long until it expires
## Screenshots

![Scanner report overview](screenshots/report.png)
![Scanner findings view 1](screenshots/findings-1.png)
![Scanner findings view 2](screenshots/findings-2.png)
![Scanner findings view 3](screenshots/findings-3.png)

## Tech stack

- **Backend:** Python, FastAPI, httpx
- **Frontend:** React (Vite)

## How to run it

You need Python 3 and Node.js installed.

**Backend**
cd backend
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
uvicorn main:app --reload


On Mac or Linux, activate with `source venv/bin/activate` instead.

**Frontend** (in a second terminal)

cd frontend
npm install
npm run dev


Open the address that `npm run dev` prints (usually http://localhost:5173)
and enter a website to scan.
