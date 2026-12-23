# Splunk Failed Login Detection & Email Alerting

**Simulated SOC detection engineering lab.** These are synthetic JSON events, not live Windows Security events or a real intrusion.

[View illustrated portfolio demonstration](./) · [Portfolio home](../../)

## Result
12 simulated EventCode 4625 failures for lab_user from documentation IP 192.0.2.10 matched an SPL threshold of 10 failures in a five-minute bucket. A Python script queried Splunk through its REST API and sent a Gmail SMTP notification; terminal and inbox screenshots validated delivery.

## Steps
1. Run `python generate_events.py` to generate `failed_login_test.jsonl`.
2. In Splunk Enterprise, create index `soc_lab`; upload the JSONL file using sourcetype `SOC_Lab`.
3. Search:
```spl
index=soc_lab sourcetype="SOC_Lab" simulation=true EventCode=4625
| bin _time span=5m
| stats count AS failed_attempts BY _time, src_ip, user
| where failed_attempts >= 10
| table _time, src_ip, user, failed_attempts
```
4. Install dependencies: `python -m pip install -r requirements.txt`.
5. Copy `.env.example` to `.env` and set credentials **locally**. Never commit `.env`.
6. Test SMTP: `python soc_alert.py --test-email`.
7. Execute detection: `python soc_alert.py --once`.

## Safety and limitations
- `192.0.2.10` is a reserved documentation IP; no external attacker is implied.
- Do not upload credentials, local state files or virtual environments.
- Use a trusted Splunk CA certificate and `SPLUNK_VERIFY_TLS=true` outside isolated development.
- The 12 synthetic events have a common timestamp; the exercise does not establish live monitoring performance.
- Email receipt is demonstrated, but scheduled polling and duplicate suppression are not independently validated.

## Evidence
The portfolio demonstration documents the SPL result, Python alert execution and Gmail receipt observed on 23 December 2026.
