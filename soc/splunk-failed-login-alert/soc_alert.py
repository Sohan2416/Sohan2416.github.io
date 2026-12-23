import os, json, time, smtplib, ssl, argparse
from datetime import datetime, timezone
from email.message import EmailMessage
from pathlib import Path
import requests
from dotenv import load_dotenv

BASE = Path(__file__).resolve().parent
load_dotenv(BASE / '.env')
API = os.getenv('SPLUNK_URL', 'https://127.0.0.1:8089').rstrip('/')
USER = os.getenv('SPLUNK_USER', 'admin')
PASSWORD = os.getenv('SPLUNK_PASSWORD', '')
INDEX = os.getenv('SPLUNK_INDEX', 'soc_lab')
VERIFY = os.getenv('SPLUNK_CA_BUNDLE') or (os.getenv('SPLUNK_VERIFY_TLS', 'false').lower() == 'true')
STATE = BASE / 'alert_state.json'

def splunk_search(query):
    if not PASSWORD:
        raise RuntimeError('Set SPLUNK_PASSWORD in .env')
    r = requests.post(f'{API}/services/search/jobs/export', auth=(USER, PASSWORD),
        data={'search': 'search ' + query, 'output_mode': 'json', 'exec_mode': 'oneshot'},
        verify=VERIFY, timeout=45)
    r.raise_for_status()
    return [x['result'] for line in r.text.splitlines() if line.strip()
            for x in [json.loads(line)] if 'result' in x]

def send_mail(subject, body):
    sender = os.getenv('GMAIL_ADDRESS', '')
    recipient = os.getenv('ALERT_TO', sender)
    password = os.getenv('GMAIL_APP_PASSWORD', '').replace(' ', '')
    if not sender or not recipient or not password:
        raise RuntimeError('Set GMAIL_ADDRESS, ALERT_TO and GMAIL_APP_PASSWORD in .env')
    msg = EmailMessage()
    msg['From'], msg['To'], msg['Subject'] = sender, recipient, subject
    msg.set_content(body)
    with smtplib.SMTP_SSL('smtp.gmail.com', 465, context=ssl.create_default_context(), timeout=30) as smtp:
        smtp.login(sender, password)
        smtp.send_message(msg)

def detect():
    query = (f'index={INDEX} sourcetype="SOC_Lab" simulation=true EventCode=4625 '
             '| bin _time span=5m '
             '| stats count as failures latest(_time) as last_seen by _time, src_ip, user '
             '| where failures >= 10 '
             '| eval window_start=strftime(_time, "%Y-%m-%d %H:%M:%S") '
             '| table window_start src_ip user failures')
    return splunk_search(query)

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--test-email', action='store_true')
    parser.add_argument('--once', action='store_true')
    parser.add_argument('--interval', type=int, default=60)
    args = parser.parse_args()
    if args.test_email:
        send_mail('[LAB] Splunk email integration test', 'Python to Gmail SMTP works. This is a test, not a security incident.')
        print('Test email sent.')
        return
    if args.interval < 10:
        parser.error('--interval must be at least 10 seconds')
    while True:
        try:
            seen = set(json.loads(STATE.read_text(encoding='utf-8'))) if STATE.exists() else set()
            for row in detect():
                key = '|'.join(str(row.get(k,'')) for k in ('window_start','src_ip','user'))
                if key in seen:
                    continue
                body = (f'SIMULATED SECURITY ALERT (LAB ONLY)\n\n'
                        f'Detection: 10+ failed logins in a 5-minute window\n'
                        f'Source IP: {row.get("src_ip")}\nUser: {row.get("user")}\n'
                        f'Failed attempts: {row.get("failures")}\n'
                        f'Window start: {row.get("window_start")}\n'
                        f'Splunk index: {INDEX}\n\nThis is test data, not a confirmed attack.')
                send_mail('[LAB][HIGH] Simulated Failed Login Alert', body)
                seen.add(key)
                STATE.write_text(json.dumps(sorted(seen), indent=2), encoding='utf-8')
                print('Alert email sent:', key)
            print('Checked Splunk at', datetime.now(timezone.utc).isoformat())
        except Exception as exc:
            print('Error:', exc)
            if args.once:
                raise
        if args.once:
            break
        time.sleep(args.interval)

if __name__ == '__main__':
    main()
