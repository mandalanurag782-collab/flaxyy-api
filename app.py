from flask import Flask, request, jsonify, send_from_directory
import re

app = Flask("Flaxyy", static_folder='.', static_url_path='')

@app.route('/')
def home():
    return send_from_directory('.', 'index.html')

@app.route('/api/flaxyy/register', methods=['POST'])
def flaxyy_register():
    data = request.get_json()

    username = data.get('username', '').strip()
    password = data.get('password', '')
    re_password = data.get('re_password', '')
    email = data.get('email', '').strip()
    country = data.get('country', '').strip()

    if not all([username, password, re_password, email, country]):
        return jsonify({"error": "Sabhi fields required hain"}), 400

    if len(username) < 3:
        return jsonify({"error": "Username kam se kam 3 characters ka ho"}), 400

    if password != re_password:
        return jsonify({"error": "Passwords match nahi kar rahe"}), 400

    if len(password) < 8:
        return jsonify({"error": "Password kam se kam 8 characters ka ho"}), 400

    email_regex = r'^[\w\.-]+@[\w\.-]+\.\w+$'
    if not re.match(email_regex, email):
        return jsonify({"error": "Valid email daalein"}), 400

    return jsonify({
        "message": "Flaxyy registration successful",
        "user": {
            "username": username,
            "email": email,
            "country": country
        }
    }), 201

if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000, debug=True)
