---
title: Incident Severity and Confidence Classification
version: 1.0
---
## 1. Severity bands
Severity reflects potential impact. Acme uses a points-based model: Low 0-29, Medium 30-49, High 50-74, Critical 75-100. Points come from documented indicators, not from analyst intuition or AI judgement.

## 2. Confidence
Confidence reflects how strongly the available evidence supports the conclusion. It increases with independent data sources (authentication logs, user baseline, threat intelligence, endpoint records) and corroborating indicators. A Critical-severity hypothesis can still have low confidence; such cases must go to human review.

## 3. Human review requirement
All Medium and above findings, and any finding with confidence below 0.40, require analyst review before an incident is confirmed or any response action is requested. L1 analysts may approve Low and Medium only.

## 4. Threat intelligence caveat
An indicator match is evidence to investigate, not proof of compromise. Indicators can be stale, shared infrastructure, or false positives.
