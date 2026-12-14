---
title: Password Guessing and Spray Handling Standard
version: 1.1
---
## 1. Definitions
Brute force: many password attempts against one account. Password spray: a few attempts against many accounts from the same source, designed to stay below lockout thresholds.

## 2. Detection thresholds
Five or more failed logins for one account, or failures against three or more distinct accounts from one source IP within 30 minutes, must be investigated. Spray patterns are higher priority than single-account guessing because they indicate a targeted campaign.

## 3. Response
Block the offending source IP at the perimeter after analyst approval. Check every targeted account for a subsequent successful login; any success converts the case into an Account Compromise investigation. Notify targeted users to watch for MFA prompts they did not initiate.

## 4. Reporting
Record source IPs, targeted accounts, time window, and whether any attempt succeeded.
