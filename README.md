# IDOR access control assessment (Turnstile)

An assessment of insecure direct object references in OWASP WebGoat, extended with a test lab that verifies authorisation for every user, record and action.

[Case study](https://abdelrahman-alkhatib-production.up.railway.app/project-webgoat-idor.html) | [Article](https://abdelrahman-alkhatib-production.up.railway.app/article-webgoat-idor.html)

![Table of seven visitors and six records. Red squares mark actions the half repaired portal allowed by mistake.](docs/access-2.webp)

*The half repaired version. Each red square is an action that worked although the policy refuses it.*

## Problem statement

Authentication proves who a user is. It does not decide which records that user may access. This assessment tested whether the application enforced that second decision.

## Objectives

- Determine whether a user can read or modify another user’s record.
- Collect evidence of the actual impact.
- Define the missing control and test it for every role.

## Key features

- Documented unauthorised read and edit in OWASP WebGoat
- School portal in three versions: unprotected, partly fixed and fully protected
- 176 authorisation cases across users, records and actions
- Impact verified in the stored record before and after each request
- Interactive request console

## Technical architecture

1. **Signed-in user.** Requests a profile by its ID.
2. **WebGoat.** Loads whichever record matches the ID in the address.
3. **Missing check.** Nothing compares the signed-in user with the owner of the record.
4. **Another profile.** The server returns it, and also accepts changes to it.
5. **Modelled fix.** A Python function that compares requester and owner. It allowed one case and denied the other.

**Built with:** OWASP WebGoat, Docker, Python, Firefox developer tools, VirtualBox

## Installation and usage

Python 3.12 or newer. Nothing else has to be installed. The WebGoat part needs Docker and is described in the report.

```
# Open the interface
python app.py

# Test all three versions
python app.py check
```

On Windows, double-click `start.bat`. The interface opens at http://127.0.0.1:8107 and is not reachable from other machines. `demo/index.html` shows recorded results without running anything.

Run the tests with `python -m unittest discover -s tests`.

## Results and testing

Confirmed unauthorised read and edit access in an isolated lab, then verified 176 authorisation cases in the extended test lab. 12 automated tests.

### Test environment

When a signed-in user requests a profile, how does the application decide whether that user may read or change it? I studied this in OWASP WebGoat, a deliberately vulnerable training application, on two virtual machines joined by an internal network.

### Establishing a baseline

I first recorded who was signed in and what the server sent for that user's own profile. The page displayed three fields. The response contained five, including the role and user ID.

### Findings and impact

Requesting nearby IDs in the same session returned another user's full profile, which is a confidentiality failure. A PUT request to the same address then changed that profile's colour and role, and a fresh read confirmed the stored values had changed. That is an integrity failure.

### Root cause and control

The server needs to compare the signed-in user with the owner of the record for every read and every edit. I modelled that rule as a small Python function and tested an allowed and a denied case. It was a local model of the fix, not a patch to WebGoat.

### Extended authorisation testing

The original assessment covered one allowed and one denied case. It was later extended with a practice portal that tests every combination of user, record and action. The unprotected version permitted 116 unauthorised actions, and a common partial fix still permitted 56. The complete fix permitted none, without blocking legitimate access.

Expected results are defined in a separate policy table, so errors in the application’s own rules cannot influence the outcome.

## Scope and limitations

- The added portal is a practice application, not WebGoat.
- It studies permissions only. Passwords and sessions are simplified.

## What I learned

- Reading and editing need separate checks. Both failed here, with different consequences.
- Leaving a field off the page does not keep it private if the server still sends it.

## Origin

Completed coursework for Ethical Hacking, Al Ain University, later extended. All names, addresses and data in the examples are fictional.
