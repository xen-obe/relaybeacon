"""Synthetic reports and old SQLite rows for offline migration checks."""

import json

import apk_store as store
from relay_beacon.experiments_token import Exchange, token_consistency


def experiment_result(total=12, *, model='sample', api='responses', status=200, body=None,
                      sample=True, access_limited=False):
    request = json.dumps(dict(model=model, stream=False, input='OK'), separators=(',', ':')).encode()
    if body is None:
        usage = (dict(input_tokens=7, output_tokens=5, total_tokens=total) if api == 'responses'
                 else dict(prompt_tokens=7, completion_tokens=5, total_tokens=total))
        body = json.dumps(dict(usage=usage), separators=(',', ':')).encode()
    record = token_consistency(Exchange(request, body, status=status) if sample else None)
    return dict(report=record.to_dict(), model=model, api_type=api,
                credential_storage='anonymous', access_limited=access_limited)


def legacy_row(site_id, **changes):
    """Insert a pre-migration row; production no longer provides this write API."""
    data = dict(model='old-model', verified_at=123, score=100, verdict='clean',
                evidence_level='E3', risk_level='LOW')
    data.update(changes)
    with store._transaction(write=True) as db:
        record_id = db.execute('''INSERT INTO verifications
            (site_id,verified_at,model,evidence_level,risk_level,payload) VALUES (?,?,?,?,?,?)''',
            (site_id, data['verified_at'], data['model'], data['evidence_level'],
             data['risk_level'], json.dumps(data, ensure_ascii=False))).lastrowid
    return record_id
