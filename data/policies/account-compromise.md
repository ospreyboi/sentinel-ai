---
title: Account Compromise Response Procedure
version: 1.3
---
## 1. Scope
Applies to any suspected unauthorised use of an Acme identity, including password guessing followed by a successful login, logins from threat-intelligence-listed infrastructure, and impossible-travel patterns.

## 2. Triage criteria
Treat an account as potentially compromised when two or more of the following are observed within 60 minutes: repeated failed logins, a successful login after failures, a login from a location or device never seen for the user, a source IP with suspicious or malicious reputation, or an endpoint alert on a device owned by the user.
A single weak signal (for example, a new country with a known device and clean IP) is not enough to declare compromise; record it and verify with the user.

## 3. Containment (requires analyst approval)
The SOC may request the identity team to: force a password reset, revoke active sessions and refresh tokens, and require MFA re-registration. AI assistants may recommend these steps but must never execute them; a human analyst approves every containment action.

## 4. Evidence preservation
Preserve authentication logs for the affected user for at least the previous 14 days, the endpoint alert records, and the threat-intelligence match. Record event IDs in the incident so the timeline can be reconstructed.

## 5. Escalation
Escalate to the Identity Security team within 30 minutes for High or Critical incidents. Escalate to the SOC Manager if a privileged or finance account is involved.

## 6. Closure
Close only after the user confirms the activity, credentials are rotated, and no further suspicious activity is observed for 24 hours.
