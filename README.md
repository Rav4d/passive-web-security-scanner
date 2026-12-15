# Passive Web Security Scanner

A web app that checks a website's security headers and gives it a graded
report. Enter a site address and it returns a score, a letter grade, and a
list of passed and failed checks, with a suggested fix for each failure.

It only makes a normal request and reads the response. It does not attack
or probe the site.

## What it checks

It looks for six security headers:

- Strict-Transport-Security (HSTS)
- Content-Security-Policy
- X-Content-Type-Options
- X-Frame-Options
- Referrer-Policy
- Permissions-Policy
## Tech stack

- **Backend:** Python, FastAPI, httpx
- **Frontend:** React (Vite)

## How to run it

You need Python 3 and Node.js installed.

**Backend**

```
cd backend
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
uvicorn main:app --reload
```

On Mac or Linux, activate with `source venv/bin/activate` instead.

**Frontend** (in a second terminal)

```
cd frontend
npm install
npm run dev
```

Open the address that `npm run dev` prints (usually http://localhost:5173)
and enter a website to scan.
