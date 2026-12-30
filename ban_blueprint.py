from flask import Blueprint, request, jsonify, send_from_directory
import requests
import warnings

warnings.filterwarnings('ignore')

from bann import (
    inspect_access_token,
    run_access_flow,
    run_jwt_flow,
    REGION_DEFAULT,
    random_open_id,
)

ban_bp = Blueprint('ban', __name__)


@ban_bp.route('/ban-ui')
def ban_ui():
    return send_from_directory('templates', 'ban.html')


@ban_bp.route('/ban', methods=['POST'])
def ban_endpoint():
    data = request.get_json(silent=True) or {}
    token = (data.get('token') or '').strip()
    token_type = (data.get('type') or 'access').lower()
    region = (data.get('region') or REGION_DEFAULT).strip().upper() or REGION_DEFAULT
    manual_open_id = (data.get('open_id') or '').strip()

    if not token:
        return jsonify({'error': 'Token required'}), 400

    if token_type not in ('access', 'jwt'):
        return jsonify({'error': "type must be 'access' or 'jwt'"}), 400

    session = requests.Session()
    session.verify = False

    info = {}
    if token_type == 'access':
        info = inspect_access_token(session, token) or {}
        open_id = info.get('open_id') or manual_open_id
        if not open_id:
            return jsonify({
                'error': 'Inspect failed and no manual open_id given',
                'hint': 'Token inspect network pe fail hua — open_id manually daal',
                'inspect': info,
            }), 400
        preferred = int(info.get('platform') or 4)
        platforms = [preferred] + [p for p in range(1, 10) if p != preferred]
        result = run_access_flow(session, token, open_id, region, platforms)
        result['uid'] = info.get('uid')
        result['open_id'] = open_id
    else:
        open_id = manual_open_id or random_open_id()
        platforms = list(range(1, 10))
        result = run_jwt_flow(session, token, open_id, region, platforms)
        result['open_id'] = open_id

    if result.get('success'):
        verdict = 'BANNED' if result.get('banned') else 'ACTIVE'
    else:
        statuses = [t.get('status') for t in result.get('tried', []) if t.get('status')]
        verdict = 'BANNED' if any(s in (401, 403) for s in statuses) else 'UNKNOWN'

    result['verdict'] = verdict
    return jsonify(result)
