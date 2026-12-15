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
