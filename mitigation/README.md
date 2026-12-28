
# IR-NwIDF — AI Mitigation Module

## Overview

The AI mitigation module generates context-aware defensive
recommendations using Google Gemini.

It considers:
- LightGBM prediction and confidence
- Structured behavioural evidence
- SHAP feature contributions
- Collective Memory records
- Digital Twin impact simulation

AI recommendations are generated asynchronously and stored
in SQL Server.

## Module Structure

| File | Responsibility |
|---|---|
| decision_schema.py | Structured mitigation decision validation |
| context_builder.py | Incident context preparation |
| gemini_engine.py | Gemini integration and safe fallback |
| ai_worker.py | Background processing and duplicate prevention |
| network_scope.py | Authorized network scope validation |
| decision_repository.py | SQL Server decision storage |

## Offline Development

Sample data is available at:

data/samples/ai_mitigation_decisions.json

The dataset contains eight synthetic mitigation decisions.

These samples can be used without GNS3, Kali Linux,
SQL Server or a Gemini API key.

All sample values are synthetic and must not be treated
as experimental results or executed against real hosts.

## Loading Sample Decisions

```python
import json

with open("data/samples/ai_mitigation_decisions.json") as file:
    data = json.load(file)

for record in data["decisions"]:
    print(record["attack_type"])
    print(record["decision"]["action"])
```

Run this code from the project root directory.

## Supported Mitigation Actions

- monitor
- alert
- rate_limit
- block_source
- isolate_host
- manual_review

## Database Integration

Table: dbo.AIMitigationDecisions

The database schema is available in db/schema.sql.

Important integration fields:

- DecisionID
- IncidentID
- Action
- RiskLevel
- TargetIP
- DurationSeconds
- Reasoning
- EvidenceUsed
- RequiresManualReview
- DecisionSource
- ModelName
- LatencySeconds
- PolicyStatus
- EnforcementStatus

New recommendations have the following default statuses:

- PolicyStatus: Pending
- EnforcementStatus: NotExecuted

## Team Integration

### Policy Validation

Validate the recommended action, target IP, whitelist,
duration and independent incident evidence.

Reject unsafe or unauthorized recommendations.

Disruptive actions require manual review.

### Firewall Enforcement

Consume only independently validated and explicitly
authorized decisions.

Implement enforcement verification, expiration and rollback.

Use mock enforcement during offline development.

Never execute synthetic sample decisions against real hosts.

### Dashboard and Evaluation

Display the recommended action, risk level, reasoning,
evidence, response latency and decision source.

Display policy and enforcement statuses separately.

Do not count recommendations as successfully mitigated
attacks unless enforcement and its effect are verified.

## Live Configuration

Install project dependencies using:

pip install -r requirements.txt

Copy .env.example to .env and configure the Gemini API key.

AI_MITIGATION_ENABLED is false by default.

Enable it only in an authorized, isolated test environment
where external processing of selected telemetry is permitted.

Never commit the actual .env file.

## Safety and Limitations

The AI engine generates recommendations only.

It does not directly execute firewall commands.

Endpoint IP addresses are replaced with symbolic identifiers
before Gemini requests. Behavioural evidence is restricted
to approved numerical indicators.

If both Gemini models fail, the engine recommends manual review.

The current implementation has been tested with live GNS3
incidents and SQL Server storage. Detection accuracy,
mitigation effectiveness and large-scale performance require
further evaluation.

Duplicate prevention is limited to the worker's runtime cache.
