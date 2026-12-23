import json
from datetime import datetime, timezone
from pathlib import Path
now = datetime.now(timezone.utc).isoformat()
out = Path(__file__).resolve().parent / 'failed_login_test.jsonl'
with out.open('w', encoding='utf-8') as f:
    for i in range(12):
        f.write(json.dumps({'timestamp': now, 'EventCode': 4625, 'src_ip': '192.0.2.10', 'user': 'lab_user', 'simulation': 'true', 'result': 'failed', 'attempt': i+1}) + '\n')
print('Created:', out)
