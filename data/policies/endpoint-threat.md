---
title: Endpoint Threat Response Playbook
version: 2.0
---
## 1. Scope
Covers EDR detections such as suspicious script execution, credential-access tooling, and unexpected outbound connections from user workstations.

## 2. Initial assessment
Correlate the endpoint alert with network logs from the same host within 15 minutes. An outbound connection to an IP or domain with malicious reputation after a suspicious process is strong evidence of command-and-control activity.

## 3. Containment (requires analyst approval)
Request network isolation of the host through the EDR console, preserve volatile evidence where possible, and disable the logged-on user's sessions if credential theft is suspected. Isolation must be approved by an L2 analyst or SOC Manager for hosts marked high criticality.

## 4. Evidence
Keep process trees, hashes, network connection records and the EDR alert ID. Do not execute suspicious files outside an approved sandbox.
