import json
from datetime import datetime, timezone
from pathlib import Path

out = Path(__file__).resolve().parent / 'failed_login_test.jsonl'
now = datetime.now(timezone.utc).isoformat()
with out.open('w', encoding='utf-8') as f:
    for i in range(1, 13):
        event = {'timestamp': now, 'EventCode': 4625, 'src_ip': '192.0.2.10',
                 'user': 'lab_user', 'result': 'failed', 'simulation': True, 'attempt': i}
        f.write(json.dumps(event) + '\n')
print('Created:', out)
