from flask import Flask, render_template, request, jsonify, redirect, url_for, send_from_directory, session, flash, g
import json
import os
from flask_cors import CORS # pyright: ignore[reportMissingModuleSource]
import random
from datetime import datetime, timedelta
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename
from functools import wraps
import secrets
import webbrowser
import time
import jwt

# For wallet signature verification (optional imports)
try:
    from eth_account.messages import encode_defunct # type: ignore
    from eth_account import Account # type: ignore
except Exception as e:
    encode_defunct = None
    Account = None
    print("Warning: eth_account not available - some wallet features will be disabled.", e)

import hashlib
import hmac

# For MySQL (optional)
try:
    import mysql.connector # type: ignore
except Exception as e:
    mysql = None
    print("Warning: mysql-connector-python not available - MySQL features will be disabled.", e)

# For Google OAuth (optional)
try:
    from authlib.integrations.flask_client import OAuth # pyright: ignore[reportMissingImports]
except Exception as e:
    OAuth = None
    print("Warning: authlib not available - OAuth features will be disabled.", e)

# Compute absolute path to the backend and resource directories
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
# Candidate template directories
candidate_templates_1 = os.path.abspath(os.path.join(BASE_DIR, '..', 'templates'))  # react-app/templates
candidate_templates_2 = os.path.abspath(os.path.join(BASE_DIR, '..', '..', 'templates'))  # repo-level templates/

# Choose templates dir: prefer react-app/templates if it has index.html, otherwise repo-level templates
if os.path.exists(os.path.join(candidate_templates_1, 'index.html')):
    TEMPLATES_DIR = candidate_templates_1
elif os.path.exists(os.path.join(candidate_templates_2, 'index.html')):
    TEMPLATES_DIR = candidate_templates_2
else:
    TEMPLATES_DIR = candidate_templates_1

# Candidate static directories
candidate_static_1 = os.path.abspath(os.path.join(BASE_DIR, '..'))  # react-app/
candidate_static_2 = os.path.abspath(os.path.join(BASE_DIR, '..', '..'))  # repo root

# Prefer repo root static if it has common assets like style.css
if os.path.exists(os.path.join(candidate_static_2, 'style.css')):
    STATIC_DIR = candidate_static_2
else:
    STATIC_DIR = candidate_static_1

# Create Flask app with absolute template and static folder paths
app = Flask(__name__, template_folder=TEMPLATES_DIR, static_folder=STATIC_DIR)

# Enable CORS for all routes, which is useful for development
CORS(app)

# Configuration: allow overrides from environment for safer dev/prod usage
app.config['SECRET_KEY'] = os.environ.get('FLASK_SECRET_KEY', 'a-secure-default-key-for-dev-only')
UPLOAD_FOLDER = os.path.abspath(os.environ.get('FLASK_UPLOAD_FOLDER', os.path.join(BASE_DIR, 'uploads_private')))
ALLOWED_TYPES = {"application/pdf", "image/png", "image/jpeg", "image/jpg"}
app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER
app.config['MAX_CONTENT_LENGTH'] = 16 * 1024 * 1024
app.config['TEMPLATES_AUTO_RELOAD'] = True
app.config['PORT'] = int(os.environ.get('FLASK_PORT', os.environ.get('PORT', 5501)))
JWT_SECRET = os.environ.get('JWT_SECRET') or os.environ.get('JWT_SECRET_KEY') or app.config['SECRET_KEY']

# Google OAuth Configuration
app.config['GOOGLE_CLIENT_ID'] = os.environ.get('GOOGLE_CLIENT_ID')
app.config['GOOGLE_CLIENT_SECRET'] = os.environ.get('GOOGLE_CLIENT_SECRET')

# Initialize OAuth if available
if OAuth is not None:
    oauth = OAuth(app)
    try:
        # Register Google OAuth client
        google = oauth.register(
            name='google',
            client_id=app.config['GOOGLE_CLIENT_ID'],
            client_secret=app.config['GOOGLE_CLIENT_SECRET'],
            access_token_url='https://accounts.google.com/o/oauth2/token',
            access_token_params=None,
            authorize_url='https://accounts.google.com/o/oauth2/auth',
            authorize_params=None,
            api_base_url='https://www.googleapis.com/oauth2/v1/',
            client_kwargs={'scope': 'openid email profile'},
        )
    except Exception as e:
        google = None
        print('Warning: failed to register Google OAuth client:', e)
else:
    oauth = None
    google = None

# Ensure upload directory exists
os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)

# Sample data for demonstration
SAMPLE_DEVICES = [
    {"id": 1, "name": "Smart Thermostat", "status": "online", "type": "iot"},
    {"id": 2, "name": "Security Camera", "status": "offline", "type": "iot"},
    {"id": 3, "name": "LED Lights", "status": "online", "type": "iot"}
]

SAMPLE_NFTS = [
    {"id": 1, "name": "Digital Art #1", "owner": "0x1234...", "verified": True},
    {"id": 2, "name": "Collectible #1", "owner": "0x5678...", "verified": False}
]

# In-memory storage for collected signatures
collected = []

def create_tables():
    """Create necessary MySQL tables if they don't exist."""
    if mysql_cursor is not None:
        mysql_cursor.execute("""
            CREATE TABLE IF NOT EXISTS devices (
                id INT AUTO_INCREMENT PRIMARY KEY,
                name VARCHAR(255) NOT NULL,
                type VARCHAR(50) DEFAULT 'iot',
                status VARCHAR(50) DEFAULT 'online',
                registered_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)
        mysql_cursor.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INT AUTO_INCREMENT PRIMARY KEY,
                email VARCHAR(255) UNIQUE NOT NULL,
                username VARCHAR(255),
                password VARCHAR(255) NOT NULL,
                verified BOOLEAN DEFAULT FALSE,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)
        mysql_conn.commit()
        print("MySQL tables created.")

def populate_devices():
    """Populate MySQL devices table with data from devices.json if empty."""
    if mysql_cursor is not None:
        mysql_cursor.execute("SELECT COUNT(*) as count FROM devices")
        result = mysql_cursor.fetchone()
        if result['count'] == 0:
            if os.path.exists('devices.json'):
                with open('devices.json', 'r') as f:
                    devices = json.load(f)
                for device in devices:
                    mysql_cursor.execute("""
                        INSERT INTO devices (name, type, status, registered_at)
                        VALUES (%s, %s, %s, %s)
                    """, (device.get('name'), device.get('type', 'iot'), device.get('status', 'online'), device.get('registered_at', datetime.now().isoformat())))
                mysql_conn.commit()
                print("Devices populated from devices.json")

# MySQL setup (optional)
mysql_conn = None
mysql_cursor = None
if mysql is not None:
    try:
        mysql_conn = mysql.connector.connect(
            host=os.environ.get('MYSQL_HOST', 'localhost'),
            user=os.environ.get('MYSQL_USER', 'root'),
            password=os.environ.get('MYSQL_PASSWORD', ''),
            database=os.environ.get('MYSQL_DB', 'securechain')
        )
        mysql_cursor = mysql_conn.cursor(dictionary=True)
        print("MySQL connected successfully.")
        create_tables()
        populate_devices()
    except Exception as e:
        print(f"Warning: MySQL connection failed - {e}. Using JSON fallback.")
        mysql_conn = None
        mysql_cursor = None

if mysql_cursor is not None:
    print("User store initialized: MySQL")
else:
    print("User store initialized: JSON fallback")

def _user_id(user_data):
    return str(user_data.get('id') or user_data.get('_id') or user_data.get('email'))

def _find_user_by_email(email):
    if mysql_cursor:
        mysql_cursor.execute("SELECT id, email, username, password, verified FROM users WHERE email = %s", (email,))
        return mysql_cursor.fetchone()
    users = load_users()
    user_data = users.get(email)
    if user_data:
        user_data = dict(user_data)
        user_data.setdefault('email', email)
    return user_data

def _find_user_by_id(user_id):
    if mysql_cursor:
        mysql_cursor.execute("SELECT id, email, username, password, verified FROM users WHERE id = %s", (user_id,))
        return mysql_cursor.fetchone()
    users = load_users()
    for email, user_data in users.items():
        candidate = str(user_data.get('id') or email)
        if candidate == str(user_id):
            data = dict(user_data)
            data.setdefault('email', email)
            return data
    if user_id in users:
        data = dict(users[user_id])
        data.setdefault('email', user_id)
        return data
    return None

def _create_user(email, username, password_hash, verified=False):
    if mysql_cursor:
        mysql_cursor.execute(
            "INSERT INTO users (email, username, password, verified) VALUES (%s, %s, %s, %s)",
            (email, username, password_hash, verified)
        )
        mysql_conn.commit()
        return _find_user_by_email(email)
    users = load_users()
    users[email] = {
        'id': email,
        'email': email,
        'username': username,
        'password': password_hash,
        'verified': verified,
        'role': users.get(email, {}).get('role', 'user')
    }
    save_users(users)
    return users[email]

def _delete_user(email):
    if mysql_cursor:
        mysql_cursor.execute("DELETE FROM users WHERE email = %s", (email,))
        mysql_conn.commit()
        return mysql_cursor.rowcount
    users = load_users()
    if email not in users:
        return 0
    del users[email]
    save_users(users)
    return 1

def _make_access_token(user_data):
    return jwt.encode(
        {"sub": _user_id(user_data), "exp": datetime.utcnow() + timedelta(hours=8)},
        JWT_SECRET,
        algorithm="HS256"
    )

def require_auth(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        auth = request.headers.get("Authorization", "")
        if not auth.startswith("Bearer "):
            return jsonify({"error": "Missing token"}), 401
        try:
            payload = jwt.decode(auth[7:], JWT_SECRET, algorithms=["HS256"])
            g.user_id = payload["sub"]
            g.current_user = _find_user_by_id(g.user_id)
            if g.current_user is None:
                return jsonify({"error": "Invalid token"}), 401
        except jwt.ExpiredSignatureError:
            return jsonify({"error": "Token expired"}), 401
        except jwt.InvalidTokenError:
            return jsonify({"error": "Invalid token"}), 401
        return f(*args, **kwargs)
    return decorated

# User management
def load_users():
    if os.path.exists('users.json'):
        with open('users.json', 'r') as f:
            return json.load(f)
    return {}

def save_users(users):
    with open('users.json', 'w') as f:
        json.dump(users, f, indent=2)


# ===== STATIC FILE ROUTES =====
# Serve CSS files
@app.route('/style.css')
def serve_style_css():
    return send_from_directory(STATIC_DIR, 'style.css')

@app.route('/features.css')
def serve_features_css():
    return send_from_directory(STATIC_DIR, 'features.css')

# Serve JS files
@app.route('/main.js')
def serve_main_js():
    return send_from_directory(STATIC_DIR, 'main.js')

@app.route('/react.js')
def serve_react_js():
    return send_from_directory(STATIC_DIR, 'react.js')

@app.route('/server.js')
def serve_server_js():
    return send_from_directory(STATIC_DIR, 'server.js')

# Serve JSON files
@app.route('/devices.json')
def serve_devices_json():
    return send_from_directory(STATIC_DIR, 'devices.json')

# ===== HTML PAGE ROUTES =====
@app.route('/')
def index():
    logged_in = 'user' in session
    user_email = session.get('user') if logged_in else None
    login_time = session.get('login_time') if logged_in else None
    return render_template('index.html', logged_in=logged_in, user_email=user_email, login_time=login_time)


@app.route('/live')
def live():
    """Explicit rendered view of index.html for development/test."""
    logged_in = 'user' in session
    user_email = session.get('user') if logged_in else None
    login_time = session.get('login_time') if logged_in else None
    return render_template('index.html', logged_in=logged_in, user_email=user_email, login_time=login_time)


if os.getenv("FLASK_DEBUG", "0") == "1":
    # Debug info endpoint to help verify paths and files
    @app.route('/_debug_info')
    def debug_info():
        return jsonify({
            'STATIC_DIR': STATIC_DIR,
            'TEMPLATES_DIR': TEMPLATES_DIR,
            'index_exists': os.path.exists(os.path.join(TEMPLATES_DIR, 'index.html'))
        })

    @app.route('/debug_render')
    def debug_render():
        """Return the rendered index.html for local debugging only."""
        logged_in = 'user' in session
        user_email = session.get('user') if logged_in else None
        login_time = session.get('login_time') if logged_in else None
        html = render_template('index.html', logged_in=logged_in, user_email=user_email, login_time=login_time)
        if request.args.get('verbose') == '1' and app.debug:
            try:
                snippet = html.replace('\n', ' ')[:300]
            except Exception:
                snippet = str(html)[:300]
            app.logger.debug("/debug_render: length=%d snippet=%s", len(html), snippet)
        return html

@app.route('/<page_name>.html')
def serve_html_page(page_name):
    """Generic route to serve any .html file from the templates directory."""
    logged_in = 'user' in session
    user_email = session.get('user', '')
    login_time = session.get('login_time', '')
    template_name = f"{page_name}.html"
    
    # Security: Ensure the page_name is simple and doesn't contain path traversal characters.
    if not page_name.isalnum() and '_' not in page_name:
        return "Invalid page name", 404
        
    template_path = os.path.join(TEMPLATES_DIR, template_name)
    if not os.path.exists(template_path):
        return "Page not found", 404
        
    return render_template(template_name, logged_in=logged_in, user_email=user_email, login_time=login_time)

@app.route('/react')
@app.route('/react/<path:path>')
def react(path=None):
    return send_from_directory('../frontend/react-app/build', 'index.html')

@app.route('/react/static/<path:filename>')
def serve_react_static(filename):
    return send_from_directory('../frontend/react-app/build/static', filename)

# ===== API ROUTES =====
@app.route('/api/devices', methods=['GET'])
def get_devices():
    """Get all IoT devices"""
    try:
        if mysql_cursor:
            mysql_cursor.execute("SELECT id, name, type, status, registered_at FROM devices")
            devices = mysql_cursor.fetchall()
            return jsonify(devices)
        else:
            # Fallback to JSON
            if os.path.exists('devices.json'):
                with open('devices.json', 'r') as f:
                    devices = json.load(f)
                return jsonify(devices)
            return jsonify(SAMPLE_DEVICES)
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/devices', methods=['POST'])
def add_device():
    """Add a new IoT device"""
    try:
        data = request.json
        if not data or 'name' not in data:
            return jsonify({'error': 'Device name is required'}), 400

        if mysql_cursor:
            mysql_cursor.execute("""
                INSERT INTO devices (name, type, status, registered_at)
                VALUES (%s, %s, %s, %s)
            """, (data['name'], data.get('type', 'iot'), data.get('status', 'online'), datetime.now().isoformat()))
            mysql_conn.commit()
            device_id = mysql_cursor.lastrowid
            new_device = {
                'id': device_id,
                'name': data['name'],
                'type': data.get('type', 'iot'),
                'status': data.get('status', 'online'),
                'registered_at': datetime.now().isoformat()
            }
        else:
            # Fallback to JSON
            devices = []
            if os.path.exists('devices.json'):
                with open('devices.json', 'r') as f:
                    devices = json.load(f)
            new_device = {
                'id': random.randint(1000, 9999),
                'name': data['name'],
                'type': data.get('type', 'iot'),
                'status': data.get('status', 'online'),
                'registered_at': datetime.now().isoformat()
            }
            devices.append(new_device)
            with open('devices.json', 'w') as f:
                json.dump(devices, f, indent=2)

        return jsonify(new_device), 201
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/nfts', methods=['GET'])
def get_nfts():
    """Get all NFTs"""
    return jsonify(SAMPLE_NFTS)

@app.route('/api/verify-nft', methods=['POST'])
def verify_nft():
    """Verify an NFT"""
    try:
        data = request.json
        nft_id = data.get('nft_id')
        
        # Simulate verification process
        if nft_id:
            return jsonify({
                'success': True,
                'message': f'NFT {nft_id} verified successfully',
                'nft_id': nft_id,
                'verified': True,
                'timestamp': datetime.now().isoformat()
            })
        else:
            return jsonify({'success': False, 'error': 'NFT ID is required'}), 400
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/threat-scan', methods=['POST'])
def threat_scan():
    """Perform threat scan"""
    try:
        data = request.json
        target = data.get('target', '')
        
        # Simulate threat scanning
        threats = []
        if target:
            # Mock threat detection logic
            threats = [
                {
                    'type': 'malware',
                    'severity': 'medium',
                    'description': 'Potential malware signature detected',
                    'confidence': 75
                }
            ]
        
        return jsonify({
            'success': True,
            'target': target,
            'threats_found': len(threats),
            'threats': threats,
            'scan_time': datetime.now().isoformat()
        })
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/upload', methods=['POST'])
@require_auth
def handle_upload():
    """Handle file uploads"""
    try:
        if 'file' not in request.files:
            return jsonify({'error': 'No file provided'}), 400
        
        file = request.files['file']
        if file.filename == '':
            return jsonify({'error': 'No file selected'}), 400
        if file.content_type not in ALLOWED_TYPES:
            return jsonify({'error': 'File type not allowed'}), 400
        
        filename = secure_filename(file.filename)
        if not filename:
            return jsonify({'error': 'Invalid filename'}), 400
        file_path = os.path.join(app.config['UPLOAD_FOLDER'], filename)
        file.save(file_path)
        
        return jsonify({
            'success': True,
            'message': 'File uploaded successfully',
            'filename': filename,
            'url': f"/uploads/{filename}",
            'upload_time': datetime.now().isoformat()
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/wallet/connect', methods=['POST'])
def connect_wallet():
    """Simulate wallet connection"""
    try:
        data = request.json
        wallet_address = data.get('walletAddress') or data.get('wallet_address')

        if wallet_address:
            return jsonify({
                'success': True,
                'message': 'Wallet connected successfully',
                'wallet_address': wallet_address,
                'connected_at': datetime.now().isoformat()
            })
        else:
            return jsonify({'success': False, 'error': 'Wallet address is required'}), 400
    except Exception as e:
        return jsonify({'success': False, 'error': str(e)}), 500

@app.route('/api/analytics', methods=['GET'])
def get_analytics():
    """Get analytics data for dashboard"""
    try:
        # Simulate analytics data
        import random
        total_devices = random.randint(50, 200)
        secure_devices = random.randint(int(total_devices * 0.7), total_devices)
        at_risk_devices = total_devices - secure_devices
        vulnerabilities = random.randint(0, 20)

        threat_types = ['DDoS Attempt', 'Malware', 'Phishing', 'Unauthorized Access', 'Firmware Exploit']
        threat_data = [random.randint(0, 30) for _ in threat_types]

        timeline_labels = [(datetime.now() - timedelta(days=i)).strftime('%b %d') for i in range(6, -1, -1)]
        timeline_data = [random.randint(0, 20) for _ in timeline_labels]

        return jsonify({
            'total_devices': total_devices,
            'secure_devices': secure_devices,
            'at_risk_devices': at_risk_devices,
            'vulnerabilities': vulnerabilities,
            'threat_types': threat_types,
            'threat_data': threat_data,
            'timeline_labels': timeline_labels,
            'timeline_data': timeline_data
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/analytics', methods=['POST'])
def add_analytics():
    """Add analytics record"""
    try:
        data = request.json
        if not data:
            return jsonify({'error': 'Data is required'}), 400

        # For simplicity, just return success (could save to file or DB)
        record = {
            'id': random.randint(1000, 9999),
            'device_id': data.get('device_id'),
            'deviceId': data.get('deviceId'),
            'action': data.get('action'),
            'timestamp': data.get('timestamp', datetime.now().isoformat())
        }

        return jsonify(record), 201
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/devices/advanced', methods=['POST'])
def add_device_advanced():
    """Add a new IoT device with advanced registration"""
    try:
        data = request.json
        if not data or 'deviceId' not in data or 'deviceName' not in data:
            return jsonify({'error': 'Device ID and Name are required'}), 400

        # Load existing devices
        devices = []
        if os.path.exists('devices.json'):
            with open('devices.json', 'r') as f:
                devices = json.load(f)

        # Check if device ID already exists
        if any(d.get('deviceId') == data['deviceId'] for d in devices):
            return jsonify({'error': 'Device ID already exists'}), 400

        # Add new device
        new_device = {
            'deviceId': data['deviceId'],
            'deviceName': data['deviceName'],
            'deviceType': data.get('deviceType', 'Environmental Sensor'),
            'secret': data.get('secret', ''),  # Assume encrypted on client
            'registeredAt': datetime.now().isoformat()
        }
        devices.append(new_device)

        # Save to file
        with open('devices.json', 'w') as f:
            json.dump(devices, f, indent=2)

        return jsonify({'success': True, 'message': f'Device {data["deviceId"]} registered successfully', 'device': new_device}), 201
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/devices/advanced', methods=['GET'])
def get_devices_advanced():
    """Get all IoT devices for advanced view"""
    try:
        devices = []
        if os.path.exists('devices.json'):
            with open('devices.json', 'r') as f:
                devices = json.load(f)
        return jsonify(devices)
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/chat', methods=['POST'])
def chat():
    """Handle chatbot messages and return responses"""
    try:
        data = request.json
        message = data.get('message', '').strip().lower()
        response = ""

        if not message:
            response = "Hello! I'm the SecureChain Assistant. How can I help you today? Ask about our features like AI, IoT, or NFT."
        elif 'hello' in message or 'hi' in message or 'hey' in message:
            response = "Hello! I'm the SecureChain Assistant. How can I help you today? Ask about our features like AI, IoT, or NFT."
        elif 'list' in message and 'feature' in message or 'all' in message and 'feature' in message:
            response = "SecureChain offers: AI Threat Detection (ML-based real-time analysis), IoT Device Management (secure registration and monitoring), NFT Verification (blockchain-based authenticity), Cybersecurity Tools (threat scanning and mapping), Analytics Dashboard (insights and reports), Wallet Integration (secure blockchain connections). Which feature would you like to know more about?"
        elif 'ai' in message or 'threat' in message:
            response = "AI Threat Detection uses machine learning algorithms to analyze network traffic, user behavior, and logs for anomalies. It predicts and neutralizes threats proactively, integrating with analytics for detailed reports."
        elif 'iot' in message or 'device' in message:
            response = "IoT Device Management allows secure registration of devices, monitors their status, and ensures encrypted communication. It prevents unauthorized access and provides real-time alerts."
        elif 'nft' in message or 'verification' in message:
            response = "NFT Verification confirms the authenticity and ownership of non-fungible tokens using blockchain technology. It checks signatures and metadata for fraud prevention."
        elif 'cyber' in message or 'security' in message or 'threat scan' in message:
            response = "Cybersecurity Tools include threat scanning, mapping global threats, and automated incident response. It uses AI for behavioral analysis and signature detection."
        elif 'analytics' in message or 'dashboard' in message:
            response = "Analytics Dashboard provides visualizations of device data, threats, and performance metrics. It helps in decision-making with real-time charts and reports."
        elif 'wallet' in message or 'blockchain' in message:
            response = "Wallet Integration enables secure connection to blockchain wallets, signature verification, and transaction management. It supports multiple providers with nonce-based security."
        elif 'quantum' in message or 'encrypted' in message:
            response = "Quantum Security uses advanced encryption for future-proofing against quantum threats. Encrypted Communications ensure all data is protected with end-to-end encryption."
        elif 'threat scan' in message or 'scan threat' in message:
            response = "Threat Scan uses AI-powered analysis to detect potential security threats in your system or network. It scans for malware, anomalies, and vulnerabilities, providing a detailed report with severity levels and recommendations for mitigation."
        elif 'upload file' in message or 'upload' in message:
            response = "Upload File allows you to securely submit files for analysis. The system checks for malware, viruses, and other threats using advanced scanning techniques, ensuring safe handling of your data."
        elif 'register iot' in message or 'iot register' in message:
            response = "Register IoT enables secure registration of Internet of Things devices. It assigns unique identifiers, verifies authenticity, and integrates devices into the trusted network for monitored communication."
        elif 'verify nft' in message or 'nft verify' in message:
            response = "Verify NFT confirms the authenticity and ownership of non-fungible tokens. It checks blockchain records, signatures, and metadata to prevent fraud and ensure the NFT's legitimacy."
        elif 'view analytics' in message or 'analytics' in message:
            response = "View Analytics provides comprehensive dashboards and reports on system performance, threats, and device metrics. It uses data visualization to help you understand trends and make informed security decisions."
        elif 'connect wallet' in message or 'wallet connect' in message:
            response = "Connect Wallet securely links your blockchain wallet for transactions and interactions. It verifies signatures, manages connections, and ensures encrypted communication with the network."
        elif 'audit contract' in message or 'contract audit' in message:
            response = "Audit Contract analyzes smart contracts for vulnerabilities, bugs, and security flaws. It uses automated tools to review code, identify risks, and suggest improvements for safer blockchain deployments."
        elif 'scan url' in message or 'url scan' in message:
            response = "Scan URL checks web addresses for phishing, malware, and other threats. It analyzes links in real-time, providing safety assessments and warnings to protect against malicious sites."
        elif 'scan' in message:
            # Simulate threat scan response
            response = "Threat scan completed. Found 1 threat. Details: Potential malware signature detected"
        elif 'help' in message:
            response = "Commands: help, scan, wallet, block. Or ask about features like AI, IoT, NFT."
        elif 'wallet' in message and 'connect' in message:
            response = "Wallet connected successfully. Address verified."
        elif 'block' in message:
            response = "Block verified on the blockchain."
        else:
            response = "I'm sorry, I didn't understand. Try asking about AI, IoT, NFT, or say 'list all features'."

        return jsonify({'response': response})
    except Exception as e:
        return jsonify({'response': 'An error occurred. Please try again.'}), 500

@app.route('/api/wallet/collect', methods=['POST'])
def wallet_collect():
    """Collect wallet signature"""
    if Account is None or encode_defunct is None:
        return jsonify({'error': 'Ethereum signature verification is not available on the server.'}), 501
    try:
        data = request.json
        address = data.get('address')
        message = data.get('message')
        signature = data.get('signature')
        provider = data.get('provider', 'unknown')

        if not address or not message or not signature:
            return jsonify({'error': 'address, message, signature required'}), 400

        # Verify signature
        clean = message.strip()
        recovered = Account.recover_message(encode_defunct(text=clean), signature=signature)
        if recovered.lower() != address.lower():
            return jsonify({'error': 'Signature verification failed'}), 401

        # Check nonce freshness
        lines = [l.strip() for l in clean.split('\n')]
        nonce_line = next((l for l in lines if l.lower().startswith('nonce:')), None)
        if not nonce_line:
            return jsonify({'error': 'Missing nonce'}), 400
        nonce = int(nonce_line.split(':')[1])
        max_age_seconds = 5 * 60  # 5 minutes
        if abs(int(datetime.now().timestamp()) - nonce) > max_age_seconds:
            return jsonify({'error': 'Nonce expired or invalid'}), 400

        # Save to in-memory
        collected.append({'address': address, 'provider': provider, 'signedAt': datetime.now().isoformat()})

        return jsonify({'ok': True, 'address': address, 'collectedCount': len(collected)})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# New POST endpoint for submitting user data
@app.route('/submit-data-endpoint', methods=['POST'])
def submit_data():
    """Submit user data"""
    try:
        data = request.json
        user_name = data.get('user_name')
        user_email = data.get('user_email')

        # Validation
        if not user_name or not user_email:
            return jsonify({'message': 'Missing required fields.'}), 400

        # Perform business logic (e.g., save to database - pseudo-code)
        # database.saveUser({ name: user_name, email: user_email });

        # Send success response
        return jsonify({
            'message': 'User created successfully!',
            'data': {'name': user_name, 'email': user_email}
        }), 201
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# ===== AUTH ROUTES =====
@app.route('/api/signup', methods=['POST'])
def signup():
    try:
        data = request.json
        email = data.get('email')
        password = data.get('password')
        username = data.get('username', '')

        if not email or not password:
            return jsonify({'error': 'Email and password are required'}), 400

        if _find_user_by_email(email):
            return jsonify({'error': 'User already exists'}), 400
        _create_user(email, username, generate_password_hash(password), verified=False)

        return jsonify({'message': 'Signup successful'}), 201
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/login', methods=['POST'])
def login():
    try:
        data = request.json
        email = data.get('email')
        password = data.get('password')

        if not email or not password:
            return jsonify({'error': 'Email and password are required'}), 400

        user_data = _find_user_by_email(email)

        if user_data is None or not check_password_hash(user_data['password'], password):
            return jsonify({'error': 'Invalid credentials'}), 401

        session['user'] = email
        session['login_time'] = datetime.now().isoformat()

        access_token = _make_access_token(user_data)

        # Return username and token, which the frontend expects
        return jsonify({
            'message': 'Login successful', 'username': user_data.get('username', email), 'access_token': access_token
        }), 200
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/remove-login', methods=['POST'])
@require_auth
def remove_login():
    try:
        data = request.json
        email = data.get('email')

        if not email:
            return jsonify({'error': 'Email is required'}), 400

        target_user = _find_user_by_email(email)
        if target_user is None:
            return jsonify({'error': 'User not found'}), 404

        current_user = getattr(g, 'current_user', None)
        is_self = _user_id(target_user) == str(g.user_id)
        is_admin = current_user and current_user.get('role') == 'admin'
        if not is_self and not is_admin:
            return jsonify({'error': 'Forbidden'}), 403

        if _delete_user(email) == 0:
            return jsonify({'error': 'User not found'}), 404

        # If the user is currently logged in, log them out
        if session.get('user') == email: # pyright: ignore[reportUnboundVariable]
            session.pop('user', None)
            session.pop('login_time', None)

        return jsonify({'message': f'User {email} removed successfully'}), 200
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/api/auth-status', methods=['GET'])
def auth_status():
    """Return whether a user is logged in and the user email (if any)."""
    try:
        logged_in = 'user' in session
        user_email = session.get('user') if logged_in else None
        return jsonify({'logged_in': logged_in, 'email': user_email}), 200
    except Exception as e:
        return jsonify({'logged_in': False, 'email': None, 'error': str(e)}), 500

@app.route('/api/logout', methods=['POST'])
def api_logout():
    session.pop('user', None)
    session.pop('login_time', None)
    return jsonify({'message': 'Logged out'}), 200

@app.route('/logout')
def logout():
    session.pop('user', None)
    return redirect(url_for('index'))

# ===== GOOGLE OAUTH ROUTES =====
@app.route('/google-login')
def google_login():
    if google is None:
        return 'Google OAuth not configured.', 501
    redirect_uri = url_for('google_callback', _external=True)
    return google.authorize_redirect(redirect_uri)

@app.route('/google-callback')
def google_callback():
    try:
        token = google.authorize_access_token()
        resp = google.get('userinfo')
        user_info = resp.json()
        

        email = user_info['email']
        name = user_info.get('name', '')

        # Load users
        users = load_users()

        # Check if user exists
        if email not in users:
            # Create new user
            users[email] = {
                'username': name,
                'password': '',  # No password for Google users
                'verified': True,
                'google_id': user_info['id']
            }
            save_users(users)

        # Login user
        session['user'] = email
        session['login_time'] = datetime.now().isoformat()

        return redirect(url_for('index'))
    except Exception as e:
        print(f"Google OAuth error: {e}")
        flash('Google login failed. Please try again.', 'error')
        return redirect(url_for('login'))

# POST endpoint for /templates/
@app.route('/templates/', methods=['POST'])
def handle_post():
    try:
        data = request.get_json()
        # Process the data as needed, e.g., log it or save to a file
        print('Received POST data:', data)
        return jsonify({'message': 'Data received successfully', 'received': data}), 200
    except Exception as e:
        return jsonify({'error': 'Invalid JSON or server error', 'detail': str(e)}), 400

@app.route('/contracts/<path:filename>')
def serve_contracts(filename):
    contracts_dir = os.path.abspath(os.path.join(BASE_DIR, '..', '..', 'contracts'))
    return send_from_directory(contracts_dir, filename)

@app.route('/api/nft/verify', methods=['POST'])
def verify_nft_api():
    data = request.get_json() or {}
    token_id = data.get('token_id') or data.get('nft_id')
    owner_address = data.get('owner_address', '')
    if not token_id:
        return jsonify({'error': 'Token ID required'}), 400
    return jsonify({
        'verified': True,
        'nft': {
            'token_id': token_id,
            'owner_address': owner_address,
            'verified': True
        }
    })

@app.route('/api/nft/register', methods=['POST'])
@require_auth
def register_nft_api():
    data = request.get_json() or {}
    token_id = data.get('token_id')
    owner_address = data.get('owner_address')
    if not token_id or not owner_address:
        return jsonify({'error': 'Token ID and owner address required'}), 400
    return jsonify({'message': 'NFT registered successfully'}), 201

@app.route('/api/threats', methods=['GET'])
def get_threats():
    return jsonify([
        {'threat_type': 'DDoS', 'severity': 'high', 'description': 'High volume attack detected', 'status': 'active'},
        {'threat_type': 'Malware', 'severity': 'medium', 'description': 'Suspicious file upload', 'status': 'active'}
    ])

@app.route('/api/threats/scan', methods=['POST'])
@require_auth
def scan_threats():
    result = threat_scan()
    return result

@app.route('/api/system/status')
def system_status():
    try:
        device_count = 0
        if mysql_cursor:
            mysql_cursor.execute("SELECT COUNT(*) as count FROM devices")
            row = mysql_cursor.fetchone()
            device_count = row.get('count', 0) if row else 0
        elif os.path.exists('devices.json'):
            with open('devices.json', 'r') as f:
                device_count = len(json.load(f))
        else:
            device_count = len(SAMPLE_DEVICES)
        return jsonify({
            'status': 'operational',
            'services': {
                'ai_engine': 'operational',
                'blockchain_ledger': 'operational',
                'iot_registrar': 'operational',
                'quantum_encryption': 'operational'
            },
            'metrics': {
                'total_users': len(load_users()) if not mysql_cursor else None,
                'registered_devices': device_count,
                'active_threats': 2,
                'verified_nfts': len(SAMPLE_NFTS)
            },
            'last_updated': datetime.now().isoformat()
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/api/blockchain/explorer', methods=['POST'])
def blockchain_explorer():
    data = request.get_json() or {}
    query = data.get('query', '').strip()
    block = {
        'index': int(query) if query.isdigit() else 1001,
        'hash': secrets.token_hex(32),
        'transactions': random.randint(1, 50),
        'timestamp': datetime.now().isoformat()
    }
    return jsonify([block])

@app.route('/api/generate-certificate', methods=['POST'])
@require_auth
def generate_certificate():
    data = request.get_json() or {}
    name = data.get('name')
    course = data.get('course')
    if not name or not course:
        return jsonify({'error': 'Name and course required'}), 400
    certificate = {
        'id': secrets.token_hex(16),
        'name': name,
        'course': course,
        'date': data.get('date', datetime.now().date().isoformat()),
        'issuer': data.get('issuer', 'SecureChain Academy')
    }
    return jsonify({'success': True, 'certificate': certificate, 'message': 'Certificate generated successfully'})

@app.route('/api/certificates', methods=['GET'])
@require_auth
def get_certificates():
    return jsonify([])

@app.route('/api/risk/assess', methods=['POST'])
@require_auth
def assess_risk():
    data = request.get_json() or {}
    asset_id = data.get('asset_id')
    if not asset_id:
        return jsonify({'error': 'Asset ID required'}), 400
    score = random.randint(10, 95)
    if score > 70:
        analysis = 'Risk assessment completed. High risk detected. Immediate action recommended.'
    elif score > 40:
        analysis = 'Risk assessment completed. Medium risk level. Monitor closely.'
    else:
        analysis = 'Risk assessment completed. Low risk profile. Maintain current security measures.'
    return jsonify({'asset_id': asset_id, 'score': score, 'analysis': analysis, 'timestamp': datetime.now().isoformat()})

@app.route('/api/download-certificate')
@require_auth
def download_certificate():
    return jsonify({'error': 'Certificate download requires certificate generation service configuration'}), 501

@app.route('/certificate')
@require_auth
def certificate_page():
    return render_template('certificate.html', logged_in=True, user_email=g.current_user.get('email'))

# ===== CATCH-ALL STATIC FILE ROUTE =====
@app.route('/<path:filename>')
def serve_static_files(filename):
    """Serve any static files that aren't caught by specific routes"""
    normalized = filename.replace('\\', '/').lower()
    if 'uploads' in normalized or 'uploads_private' in normalized:
        return jsonify({'error': 'Not found'}), 404
    if filename.endswith(('.css', '.js', '.json', '.png', '.jpg', '.jpeg', '.gif', '.ico')):
        return send_from_directory(STATIC_DIR, filename)
    elif filename.endswith('.html'):
        try:
            return render_template(filename)
        except:
            return render_template('index.html')  # Fallback to index.html if file not found
    return render_template('index.html')  # Default to index.html for any other requests

# ===== ERROR HANDLERS =====
@app.errorhandler(404)
def not_found(error):
    return jsonify({'error': 'Endpoint not found'}), 404

@app.errorhandler(500)
def internal_error(error):
    return jsonify({'error': 'Internal server error'}), 500

if __name__ == '__main__':
    port = app.config.get('PORT', 5501)
    # Production: run with `gunicorn app:app` — never use the Werkzeug dev server in prod
    app.run(debug=os.getenv("FLASK_DEBUG", "0") == "1", host='127.0.0.1', port=port)
