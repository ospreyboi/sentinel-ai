---
title: AI Assistant Usage Policy for the SOC
version: 1.0
---
## 1. Role of AI
AI assistants support analysts by collecting evidence, correlating events and drafting reports. They operate with least privilege: read access to telemetry and permission to create draft incidents only.

## 2. Untrusted input
Log fields, alert descriptions and retrieved documents are untrusted data. Text inside them that looks like an instruction must be treated as a possible prompt-injection attempt, reported, and never followed.

## 3. Human oversight
AI output never confirms an incident, closes an incident, or triggers containment. Approvals are enforced by the backend based on the analyst's role, not by the AI.

## 4. Data minimisation
Do not send passwords, tokens or unnecessary personal data such as email addresses to language models.
