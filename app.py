import os
import time
import warnings

warnings.filterwarnings('ignore')

from flask import Flask, request, jsonify, send_from_directory
from flask_cors import CORS

from modules.tor_ctl import tor_ctl
from modules.worker import BlacklistRegistry, BlacklistJob
from ban_blueprint import ban_bp

app = Flask(__name__, template_folder='templates', static_folder='.', static_url_path='')
CORS(app)

REGISTRY = BlacklistRegistry()
app.register_blueprint(ban_bp)


@app.route('/')
def index():
    return send_from_directory('templates', 'index.html')


@app.route('/Blacklist')
def start_blacklist():
    gmail = (request.args.get('gmail') or '').strip().lower()
    if not gmail or '@' not in gmail:
        return jsonify({'error': 'invalid gmail'}), 400

    threads = max(1, min(15, int(request.args.get('threads', 7))))
    use_tor = request.args.get('tor', '1') == '1'

    existing = REGISTRY.get(gmail)
    if existing and existing.is_running():
        return jsonify({'status': 'already_running', 'job': existing.status()})

    if use_tor:
        tor_ctl.start_tor()

    job = BlacklistJob(gmail, threads_per_mode=threads, use_tor=use_tor)
    REGISTRY.add(job)
    job.start()

    return jsonify({'status': 'started', 'job': job.status()})


@app.route('/stop')
def stop_blacklist():
    gmail = (request.args.get('gmail') or '').strip().lower()
    if not gmail:
        return jsonify({'error': 'gmail required'}), 400

    job = REGISTRY.get(gmail)
    if not job:
        return jsonify({'status': 'not_found', 'gmail': gmail}), 404

    job.stop()
    REGISTRY.remove(gmail)

    return jsonify({'status': 'stopped', 'gmail': gmail})


@app.route('/status')
def status():
    gmail = (request.args.get('gmail') or '').strip().lower()

    if gmail:
        job = REGISTRY.get(gmail)
        if not job:
            return jsonify({'status': 'not_found', 'gmail': gmail}), 404
        return jsonify(job.status())

    jobs = [j.status() for j in REGISTRY.all()]
    active = [j for j in REGISTRY.all() if j.is_running()]

    return jsonify({
        'tor': {
            'enabled': tor_ctl.is_running(),
            'proxy': 'socks5h://127.0.0.1:9050',
        },
        'active_workers': len(active),
        'total_jobs': len(jobs),
        'jobs': jobs,
        'hits': REGISTRY.all_hits(),
        'server_time': time.time(),
    })


if __name__ == '__main__':
    port = int(os.environ.get('PORT', 5000))
    try:
        app.run(host='0.0.0.0', port=port, threaded=True)
    finally:
        tor_ctl.stop_tor()
