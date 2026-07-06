# ARCHIVED — this backend has been consolidated into react-app/backend/app.py
# Do not run this file. Kept for reference only.

from flask import Flask, render_template, request, jsonify, session, redirect, url_for, Response, send_file
import sqlite3
import json
import datetime
import secrets
from functools import wraps
from werkzeug.security import generate_password_hash, check_password_hash
import subprocess
from io import BytesIO
import os
from dotenv import load_dotenv
from flask_socketio import SocketIO, emit
import threading
import time

# Load environment variables
# Load environment variables
load_dotenv()

# Allow OAuth over HTTP for local testing
os.environ['OAUTHLIB_INSECURE_TRANSPORT'] = '1'

app = Flask(__name__)
app.secret_key = os.getenv('SECRET_KEY', 'default-dev-key')

# Session Config for Local HTTP Dev
app.config['SESSION_COOKIE_SECURE'] = False
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'

socketio = SocketIO(app, cors_allowed_origins="*")

# Background thread for real-time simulations (Database Backed)
from authlib.integrations.flask_client import OAuth

# Google OAuth Configuration
app.config['GOOGLE_CLIENT_ID'] = os.getenv('GOOGLE_CLIENT_ID')
app.config['GOOGLE_CLIENT_SECRET'] = os.getenv('GOOGLE_CLIENT_SECRET')

oauth = OAuth(app)
google = oauth.register(
    name='google',
    client_id=app.config['GOOGLE_CLIENT_ID'],
    client_secret=app.config['GOOGLE_CLIENT_SECRET'],
    server_metadata_url='https://accounts.google.com/.well-known/openid-configuration',
    client_kwargs={'scope': 'openid email profile'},
)

@app.route('/login/google')
def google_login():
    """Redirect to Google for Login"""
    if not app.config.get('GOOGLE_CLIENT_ID') or not app.config.get('GOOGLE_CLIENT_SECRET'):
        return """
        <h1>Configuration Error</h1>
        <p>Google Login is not configured.</p>
        <p>Please open <code>.env</code> and add your <strong>GOOGLE_CLIENT_ID</strong> and <strong>GOOGLE_CLIENT_SECRET</strong>.</p>
        <br>
        <a href="/">Go Back</a>
        """
        
    google = oauth.create_client('google')
    # Force 127.0.0.1 to avoid "Private IP" errors from Google
    redirect_uri = os.getenv('GOOGLE_REDIRECT_URI')
    if not redirect_uri:
        return "Error: GOOGLE_REDIRECT_URI not found in .env", 500
        
    print(f"DEBUG: Generated Redirect URI: {redirect_uri}")
    return google.authorize_redirect(redirect_uri)

@app.route('/auth/google/callback')
def google_callback():
    """Handle Google Callback"""
    try:
        google = oauth.create_client('google')
        token = google.authorize_access_token()
        resp = google.get('https://www.googleapis.com/oauth2/v3/userinfo')
        user_info = resp.json()
        
        email = user_info['email']
        name = user_info.get('name', email.split('@')[0])
        
        # Auto-Login / Auto-Signup
        conn = get_db_connection()
        if conn:
            cursor = conn.cursor()
            cursor.execute('SELECT * FROM users WHERE email = ?', (email,))
            user = cursor.fetchone()
            
            if user:
                # Existing User
                user_id = user['id']
            else:
                # New User (Implicit Signup)
                # Password is not used for OAuth users, but we need a dummy one or handle it in schema
                # For now, generate a random secure string so no one can guess it
                dummy_password = generate_password_hash(secrets.token_hex(16))
                cursor.execute('INSERT INTO users (email, password, username) VALUES (?, ?, ?)',
                               (email, dummy_password, name))
                user_id = cursor.lastrowid
                conn.commit()
            
            conn.close()
            
            # Set Session
            session['user_id'] = user_id
            session['user_email'] = email
            
            return redirect(url_for('index')) # Redirect to home/dashboard
            
    except Exception as e:
        return jsonify({'error': f"OAuth Error: {str(e)} - Ensure CLIENT_ID/SECRET are in .env"}), 500

def background_simulation():
    """Simulate real-time blockchain activity and save to DB"""
    while True:
        try:
            time.sleep(10) # New block every 10 seconds
            
            with app.app_context():
                conn = get_db_connection()
                if conn:
                    cursor = conn.cursor()
                    # Get max height
                    cursor.execute('SELECT MAX(height) FROM blocks')
                    result = cursor.fetchone()
                    max_h = result[0] if result and result[0] is not None else 1000
                    new_height = max_h + 1
                    
                    new_block = {
                        'height': new_height,
                        'hash': secrets.token_hex(32),
                        'txs': secrets.randbelow(51),
                        'time': datetime.datetime.now()
                    }
                    
                    cursor.execute('INSERT INTO blocks (height, hash, transactions, timestamp) VALUES (?, ?, ?, ?)',
                                   (new_block['height'], new_block['hash'], new_block['txs'], new_block['time'].isoformat()))
                    conn.commit()
                    conn.close()
                    
                    # Push via SocketIO
                    socketio.emit('new_block', {
                        'height': new_block['height'],
                        'hash': new_block['hash'],
                        'txs': new_block['txs'],
                        'time': new_block['time'].strftime('%H:%M:%S')
                    })
            
            # Simulate Threat (Frontend handles it, but let's emit)
            socketio.emit('threat_alert', {
                'id': secrets.token_hex(4),
                'type': secrets.choice(['DDoS', 'Malware', 'Phishing']),
                'severity': secrets.choice(['Low', 'Medium', 'High', 'Critical']),
                'target': f"192.168.1.{secrets.randbelow(255)}"
            })
            
        except Exception as e:
            print(f"Simulation Error: {e}")

# Start background thread
# Start background thread only if this is the main process (avoids duplicate threads in debug mode)
if os.environ.get('WERKZEUG_RUN_MAIN') == 'true':
    bg_thread = threading.Thread(target=background_simulation, daemon=True)
    bg_thread.start()

# MySQL Database Configuration
# SQLite Database Configuration
DB_NAME = 'securechain.db'

# Database connection helper
def get_db_connection():
    try:
        conn = sqlite3.connect(DB_NAME, timeout=10) # Wait up to 10s for lock
        conn.row_factory = sqlite3.Row
        return conn
    except sqlite3.Error as e:
        print(f"Error connecting to SQLite: {e}")
        return None

# Database initialization
def init_db():
    conn = get_db_connection()
    if conn is None:
        print("Failed to connect to SQLite database")
        return
    
    cursor = conn.cursor()
    
    # Users table
    cursor.execute('''CREATE TABLE IF NOT EXISTS users
                     (id INTEGER PRIMARY KEY AUTOINCREMENT,
                      email VARCHAR(255) UNIQUE NOT NULL,
                      password VARCHAR(255) NOT NULL,
                      username VARCHAR(255),
                      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)''')
    
    # Devices table
    cursor.execute('''CREATE TABLE IF NOT EXISTS devices
                     (id INTEGER PRIMARY KEY AUTOINCREMENT,
                      device_id VARCHAR(255) UNIQUE NOT NULL,
                      device_name VARCHAR(255) NOT NULL,
                      device_type VARCHAR(50) NOT NULL,
                      status VARCHAR(20) DEFAULT 'online',
                      registered_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                      user_id INT,
                      FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE)''')
    
    # Analytics table
    cursor.execute('''CREATE TABLE IF NOT EXISTS analytics
                     (id INTEGER PRIMARY KEY AUTOINCREMENT,
                      device_id VARCHAR(255),
                      action VARCHAR(255) NOT NULL,
                      timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                      user_id INT,
                      FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE)''')
    
    # Threats table
    cursor.execute('''CREATE TABLE IF NOT EXISTS threats
                     (id INTEGER PRIMARY KEY AUTOINCREMENT,
                      threat_type VARCHAR(100) NOT NULL,
                      severity VARCHAR(20) NOT NULL,
                      description TEXT,
                      detected_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                      status VARCHAR(20) DEFAULT 'active')''')
    
    # NFT Registry table
    cursor.execute('''CREATE TABLE IF NOT EXISTS nft_registry
                     (id INTEGER PRIMARY KEY AUTOINCREMENT,
                      token_id VARCHAR(255) UNIQUE NOT NULL,
                      owner_address VARCHAR(255) NOT NULL,
                      purpose TEXT,
                      verified BOOLEAN DEFAULT TRUE,
                      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)''')

    # Certificates table
    cursor.execute('''CREATE TABLE IF NOT EXISTS certificates
                     (id VARCHAR(255) PRIMARY KEY,
                      name VARCHAR(255) NOT NULL,
                      course VARCHAR(255) NOT NULL,
                      date VARCHAR(100) NOT NULL,
                      issuer VARCHAR(255) NOT NULL,
                      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)''')
    
    # Insert sample data (only if tables are empty)
    try:
        # Check if nft_registry is empty
        cursor.execute("SELECT COUNT(*) FROM nft_registry")
        if cursor.fetchone()[0] == 0:
            sample_nfts = [
                ('NFT-1001', '0x12345ABCDE67890', 'Degree Certificate'),
                ('NFT-1002', '0x98765FEDCB43210', 'Company ID'),
                ('NFT-1003', '0xABCDEF123456789', 'Software License')
            ]
            
            for nft in sample_nfts:
                cursor.execute('''INSERT OR IGNORE INTO nft_registry (token_id, owner_address, purpose)
                                 VALUES (?, ?, ?)''', nft)
        
        # Check if threats table is empty
        cursor.execute("SELECT COUNT(*) FROM threats")
        if cursor.fetchone()[0] == 0:
            sample_threats = [
                ('DDoS', 'high', 'High volume attack detected'),
                ('Malware', 'medium', 'Suspicious file upload'),
                ('Phishing', 'low', 'Fake login attempt'),
                ('Vulnerability', 'high', 'Exploitable CVE found')
            ]
            
            for threat in sample_threats:
                cursor.execute('''INSERT OR IGNORE INTO threats (threat_type, severity, description)
                                 VALUES (?, ?, ?)''', threat)
        
        conn.commit()
        print("Database initialized successfully")
        
    except sqlite3.Error as e:
        print(f"Error inserting sample data: {e}")
        conn.rollback()
    finally:
        cursor.close()
        conn.close()

# Initialize database on startup
init_db()

# Authentication decorator
def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            return jsonify({'error': 'Authentication required'}), 401
        return f(*args, **kwargs)
    return decorated_function

# CSS content as a string
CSS_CONTENT = '''
/* ===== Section Headings (Theme Color) ===== */

.threatmap-heading,
.contact-heading {
  font-size: 2em;
  font-weight: 600;
  color: var(--section-heading-color, #000);
  transition: color 0.3s;
}

body.light-mode .threatmap-heading,
body.light-mode .contact-heading {
  --section-heading-color: #000;
}

body.dark-mode .threatmap-heading,
body.dark-mode .contact-heading {
  --section-heading-color: #fff;
}

/* ===== Console Heading (Theme Color, Full Left) ===== */
.console-heading {
  font-size: 2em;
  font-weight: 600;
  color: var(--section-heading-color, #000);
  transition: color 0.3s;
  margin-left: 0;
}

body.light-mode .console-heading {
  --section-heading-color: #000;
}

body.dark-mode .console-heading {
  --section-heading-color: #fff;
}

/* ===== GLOBAL RESET ===== */
* {
  margin: 0;
  padding: 0;
  box-sizing: border-box;
}

body {
  font-family: 'Segoe UI', sans-serif;
  background-color: #0a0f1f;
  color: #f0f0f0;
  scroll-behavior: smooth;
  line-height: 1.6;
}

a {
  color: #00ffe0;
  text-decoration: none;
  transition: 0.3s;
}

a:hover {
  color: #00ffcc;
}

button {
  background: linear-gradient(90deg, #00ffe0, #007bff);
  border: none;
  padding: 10px 20px;
  color: #000;
  font-weight: bold;
  border-radius: 10px;
  cursor: pointer;
  box-shadow: 0 0 10px #00ffe0;
  transition: all 0.3s ease-in-out;
}

button:hover {
  transform: scale(1.05);
  background: linear-gradient(90deg, #007bff, #00ffe0);
}

/* ===== NAVBAR ===== */
.navbar {
  background-color: #10182f;
  padding: 15px 30px;
  display: flex;
  justify-content: space-between;
  align-items: center;
  box-shadow: 0 5px 15px rgba(0, 255, 255, 0.2);
  position: sticky;
  top: 0;
  z-index: 1000;
}

.logo {
  font-size: 1.8em;
  font-weight: bold;
  color: #02f6d9;
  text-shadow: 0 0 10px #00ffe0;
}

.nav-links {
  list-style: none;
  display: flex;
  gap: 20px;
}

.nav-links:hover {
  text-shadow: 0 0 40px #f32365;
}


.nav-links li {
  font-size: 1.1em;
}

.actions button {
  margin-left: 10px;
}

/* ===== HERO SECTION ===== */
.hero {
  text-align: center;
  padding: 100px 20px;
  background: radial-gradient(ellipse at center, #131c31 0%, #0a0f1f 100%);
  position: relative;
  overflow: hidden;
}

.hero-content {
  position: relative;
  z-index: 2;
}

.hero h1 {
  font-size: 3em;
  color: #00ffe0;
  text-shadow: 0 0 20px #00ffe0;
  margin-bottom: 15px;
}

.hero p {
  font-size: 1.2em;
  color: #bbb;
  max-width: 700px;
  margin: 0 auto 30px auto;
}

.hero-glow {
  position: absolute;
  top: -100px;
  left: 50%;
  transform: translateX(-50%);
  width: 600px;
  height: 600px;
  background: radial-gradient(circle, rgba(0, 255, 255, 0.3), transparent 40%);

  animation: pulse 4s infinite;
  z-index: 1;
}

@keyframes pulse {

  0%,
  100% {
    transform: translateX(-50%) scale(1);
    opacity: 0.5;
  }

  50% {
    transform: translateX(-50%) scale(1.2);
    opacity: 1;
  }
}

/* ===== FEATURES GRID ===== */
.features-grid {
  display: flex;
  flex-wrap: wrap;
  gap: 32px;
  justify-content: center;
  align-items: flex-start;
  width: 100%;
  max-width: 1800px;
  margin: 0 auto;
  padding-top: 150px;
}

.feature-card {
  flex: 1 1 260px;
  max-width: 320px;
  min-width: 220px;
  margin: 16px 0;
  background-color: #131c31;
  border: 1px solid #00ffe055;
  padding: 25px;
  border-radius: 15px;
  text-align: center;
  transition: transform 0.3s;
  animation: floatIn 1s ease-in;
}

.feature-card:hover {
  transform: translateY(-10px);
  box-shadow: 0 0 20px #00ffe0aa;
}

.feature-card i {
  font-size: 2em;
  display: block;
  margin-bottom: 10px;
}

/* ===== SERVICE CARDS ===== */
.service-cards {
  display: flex;
  flex-wrap: wrap;
  justify-content: center;
  gap: 40px;
  padding: 50px 20px;
  padding-top: 150px;
}

.service-card {
  width: 250px;
  background: #1d253f;
  border-radius: 15px;
  padding: 20px;
  text-align: center;
  border: 1px solid #00ffe055;
  transition: all 0.3s ease;
}

.service-card:hover {
  box-shadow: 0 0 15px #00ffe0aa;
  transform: scale(1.05);
}



/* ===== EXPLORER SECTION ===== */
.explorer {
  padding: 60px 20px;
  background-color: #0e1329;
  text-align: center;
  padding-top: 150px;
}

.explorer input {
  padding: 10px;
  width: 60%;
  max-width: 400px;
  border-radius: 8px;
  border: none;
  margin-right: 10px;
  gap: 20px;
}

.explorer pre {
  text-align: left;
  margin-top: 20px;
  background: #181f3a;
  padding: 20px;
  border-radius: 10px;
  white-space: pre-wrap;
}

/* ===== THREAT MAP & CHART ===== */
#map,
#analyticsChart {
  height: 250px;
  background: #1a1a2e;
  margin: 20px auto;
  max-width: 700px;
  border-radius: 15px;
  box-shadow: 0 0 20px #00ffe033;
  padding: 10px;
}

#threatmap {
  padding-top: 120px;
  padding-left: 50px;
}


/* ===== CONTACT FORM ===== */
.contact form {
  max-width: 500px;
  margin: auto;
  display: flex;
  flex-direction: column;
  gap: 15px;
  padding: 40px 0;
}

#contact {
  padding-left: 80px;
  padding-top: 50px;
}

.contact input,
.contact textarea {
  padding: 10px;
  border-radius: 8px;
  border: none;
  background: #131c31;
  color: #fff;
}

#formStatus {
  margin-top: 10px;
  color: #00ffe0;
}

/* ===== FOOTER ===== */
footer {
  text-align: center;
  padding: 20px;
  background-color: #10182f;
  color: #888;
  font-size: 0.9em;
}

/* ===== ANIMATIONS ===== */
@keyframes floatIn {
  0% {
    transform: translateY(50px);
    opacity: 0;
  }

  100% {
    transform: translateY(0);
    opacity: 1;
  }
}

/* Default: Dark Theme (Initial) */
:root {
  --bg-color: #0f172a;
  --text-color: #e2e8f0;
  --card-color: #1e293b;
  --accent-color: #38bdf8;
}

/* Light Theme Variables */
.light-theme {
  --bg-color: #f1f5f9;
  --text-color: #0f172a;
  --card-color: #ffffff;
  --accent-color: #2563eb;
}

body {
  background-color: var(--bg-color);
  color: var(--text-color);
  transition: background-color 0.3s ease, color 0.3s ease;
}

.card,
.feature-card,
.service-card {
  background: var(--card-color);
  transition: background 0.3s ease, color 0.3s ease;
}

a,
h1,
h2,
h3,
p,
button {
  color: var(--text-color);
}

button {
  background-color: var(--accent-color);
  border: none;
  padding: 10px 18px;
  border-radius: 5px;
  cursor: pointer;
  color: white;
  transition: background-color 0.3s ease;
}

button:hover {
  filter: brightness(1.1);
}

.actions button {
  margin-right: 10px;
}

body.light-mode {
  background-color: #f5f5f5;
  color: #111;
}

body.dark-mode {
  background-color: #0c0c1e;
  color: #f1f1f1;
}

.fax {
  background-color: #0ff;
  color: #000;
  border: none;
  border-radius: 50%;
  width: 42px;
  height: 42px;
  font-size: 20px;
  cursor: pointer;
  box-shadow: 0 0 10px #0ff;
  transition: all 0.3s ease-in-out;
  display: flex;
  align-items: center;
  justify-content: center;

}



.fax:hover {
  background-color: #00bfff;
  color: #fff;
  box-shadow: 0 0 15px #00bfff;
  transform: scale(1.1);
}

.actions {
  display: flex;
  align-items: center;
  gap: 15px;
  /* adjust spacing */
}

/* ===== THREAT SCAN RESULTS BOX ===== */
#threatScanResults {
  margin-top: 20px;
  padding: 15px;
  background: #131c31;
  border: 1px solid #00ffe055;
  border-radius: 10px;
  max-width: 500px;
  margin-left: auto;
  margin-right: auto;
  color: #00ffe0;
  font-family: monospace;
  white-space: pre-wrap;
  box-shadow: 0 0 10px #00ffe055;
}

/* ===== NFT TOKEN INPUT ===== */
#nftTokenId {
  padding: 10px;
  margin-top: 10px;
  border-radius: 8px;
  border: none;
  width: 80%;
  background: #0a0f1f;
  color: #00ffe0;
  font-size: 1em;
}

#nftVerificationResult {
  margin-top: 15px;
  color: #00ffcc;
  font-weight: bold;
  text-align: center;
}

/* ===== IOT DEVICE REGISTRATION INPUTS ===== */
#deviceName,
#deviceType {
  padding: 10px;
  margin-top: 10px;
  border-radius: 8px;
  border: none;
  width: 80%;
  background: #0a0f1f;
  color: #00ffe0;
  font-size: 1em;
}

#deviceResult {
  margin-top: 10px;
  color: #00ffcc;
  font-weight: bold;
  text-align: center;
}


/* ===== Input Fields Neon Glow Style ===== */
.input-glow {
  padding: 10px;
  margin-top: 10px;
  border-radius: 10px;
  border: 1px solid #00ffe0aa;
  width: 90%;
  background: #0c1226;
  color: #00ffe0;
  font-size: 1em;
  transition: 0.3s;
  outline: none;
  box-shadow: 0 0 8px #00ffe0aa;
}

.input-glow:focus {
  box-shadow: 0 0 12px #00ffe0;
  background: #10182f;
}

/* ===== Glow Output Box (Results) ===== */
.glow-box {
  margin-top: 15px;
  padding: 15px;
  background: #131c31;
  border: 1px solid #00ffe055;
  border-radius: 12px;
  max-width: 500px;
  margin-left: auto;
  margin-right: auto;
  color: #00ffe0;
  font-family: 'Courier New', monospace;
  white-space: pre-wrap;
  box-shadow: 0 0 12px #00ffe055;
  opacity: 0;
  transform: translateY(20px);
  transition: all 0.5s ease-out;
}

/* Fade-in animation when content is shown */
.glow-box.fade-in.show {
  opacity: 1;
  transform: translateY(0);
}

/* ===== Animated Scan Dots (optional visual) ===== */
@keyframes dots {
  0% {
    content: ".";
  }

  33% {
    content: "..";
  }

  66% {
    content: "...";
  }

  100% {
    content: ".";
  }
}

/* Reusable Animation Classes */
@keyframes glowPulse {

  0%,
  100% {
    box-shadow: 0 0 10px #00ffe033;
  }

  50% {
    box-shadow: 0 0 20px #00ffe0aa;
  }
}

/* ===== Console Heading (Left Near Margin) ===== */
.console-heading {
  font-size: 2em;
  font-weight: 600;
  color: var(--section-heading-color, #000);
  display: flex;
  align-items: flex-start;
  gap: 10px;
  justify-content: flex-start;
  margin-left: 0;
  margin-top: 24px;
  transition: color 0.ms;
}

body.light-mode .console-heading {
  --section-heading-color: #000;
}

body.dark-mode .console-heading {
  --section-heading-color: #fff;
}

/* ===== Features Row ===== */
.features-row {
  display: flex;
  flex-direction: row;
  justify-content: center;
  gap: 100px;
  margin-bottom: 60px;
}

.features-row .feature-card {
  flex: 1 1 220px;
  max-width: 320px;
  min-width: 180px;
  margin: 0 12px;
}

/* IoT Register Page */
.page-iot {
  background: linear-gradient(135deg, #0f2027, #203a43, #2c5364);
  border: 2px solid #0ff;
  box-shadow: 0px 0px 20px rgba(0, 255, 255, 0.3);
}

/* NFT Verify Page */
.page-nft {
  background: linear-gradient(135deg, #2c003e, #5a189a, #7b2cbf);
  border: 2px solid #ff00ff;
  box-shadow: 0px 0px 20px rgba(255, 0, 255, 0.4);
}

/* Analytics Page */
.page-analytics {
  background: linear-gradient(135deg, #001219, #005f73, #0a9396);
  border: 2px solid #00eaff;
  box-shadow: 0px 0px 20px rgba(0, 234, 255, 0.3);
}

/* Wallet Connect Page */
.page-wallet {
  background: linear-gradient(135deg, #141e30, #243b55);
  border: 2px solid #ffd700;
  box-shadow: 0px 0px 20px rgba(255, 215, 0, 0.4);
}
'''

# Routes
@app.route('/')
@app.route('/index.html')  # ← ADD THIS LINE
def index():
    """Main page - serves as login page"""
    logged_in = 'user' in session
    return render_template('index.html', logged_in=logged_in, user_email=session.get('user'))

@app.route('/style.css')
def serve_css():
    return Response(CSS_CONTENT, mimetype='text/css')

@app.route('/login.html')
def login_page():
    return render_template('login.html')

@app.route('/threatscan.html')
def threat_scan():
    return render_template('threatscan.html')

@app.route('/registeriot.html')
def register_iot():
    return render_template('registeriot.html')

@app.route('/verifynft.html')
def verify_nft():
    return render_template('verifynft.html')

@app.route('/datavault.html')
def data_vault():
    return render_template('datavault.html')

@app.route('/certificate-generator.html')
def certificate_generator():
    return render_template('certificate-generator.html')

@app.route('/riskscore.html')
def risk_score():
    return render_template('riskscore.html')

@app.route('/quarantine.html')
def quarantine():
    return render_template('quarantine.html')

@app.route('/connectwallet.html')
def connect_wallet():
    return render_template('connectwallet.html')

@app.route('/dashboardview.html')
def dashboard_view():
    return render_template('dashboardview.html')

@app.route('/encrypted.html')
def encrypted():
    return render_template('encrypted.html')

@app.route('/ecertificate.html')
def ecertificate():
    return render_template('ecertificate.html')

@app.route('/ai.html')
def ai():
    return render_template('ai.html')

@app.route('/cyber.html')
def cyber():
    return render_template('cyber.html')

@app.route('/iot.html')
def iot():
    return render_template('iot.html')

@app.route('/nft.html')
def nft():
    return render_template('nft.html')

@app.route('/wallet.html')
def wallet():
    return render_template('wallet.html')

@app.route('/analytics.html')
def analytics():
    return render_template('analytics.html')

@app.route('/quantum.html')
def quantum():
    return render_template('quantum.html')

@app.route('/deploy.html')
def deploy_page():
    return render_template('deploy.html')

@app.route('/contracts/<path:filename>')
def serve_contracts(filename):
    return send_file(os.path.join('contracts', filename))

# API Routes
@app.route('/api/auth-status')
def auth_status():
    """Check if user is logged in"""
    if 'user_id' in session:
        conn = get_db_connection()
        if conn is None:
            return jsonify({'logged_in': False, 'error': 'Database connection failed'})
        
        cursor = conn.cursor()
        cursor.execute('SELECT email FROM users WHERE id = ?', (session['user_id'],))
        user = cursor.fetchone()
        cursor.close()
        conn.close()
        
        if user:
            return jsonify({
                'logged_in': True,
                'email': user['email']
            })
    return jsonify({'logged_in': False})

@app.route('/api/login', methods=['POST'])
def login():
    """User login endpoint with Implicit Signup"""
    data = request.get_json()
    email = data.get('email')
    password = data.get('password')
    
    if not email or not password:
        return jsonify({'error': 'Email and password required'}), 400
    
    conn = get_db_connection()
    if conn is None:
        return jsonify({'error': 'Database connection failed'}), 500
    
    cursor = conn.cursor()
    try:
        cursor.execute('SELECT * FROM users WHERE email = ?', (email,))
        user = cursor.fetchone()
        
        if user:
            # User exists, verify password
            if check_password_hash(user['password'], password):
                session['user_id'] = user['id']
                session['user_email'] = user['email']
                return jsonify({
                    'message': 'Login successful',
                    'user': {
                        'id': user['id'],
                        'email': user['email'],
                        'username': user['username']
                    }
                })
            else:
                return jsonify({'error': 'Invalid credentials (password incorrect for existing user)'}), 401
        else:
            # User does NOT exist, create them (Implicit Signup)
            hashed_password = generate_password_hash(password)
            username = email.split('@')[0] # Default username
            
            cursor.execute('INSERT INTO users (email, password, username) VALUES (?, ?, ?)',
                          (email, hashed_password, username))
            user_id = cursor.lastrowid
            conn.commit()
            
            session['user_id'] = user_id
            session['user_email'] = email
            
            return jsonify({
                'message': 'Account created and logged in successfully',
                'user': {
                    'id': user_id,
                    'email': email,
                    'username': username
                }
            })
            
    except Exception as e:
        return jsonify({'error': str(e)}), 500
    finally:
        cursor.close()
        conn.close()

@app.route('/api/signup', methods=['POST'])
def signup():
    """User registration endpoint"""
    data = request.get_json()
    email = data.get('email')
    password = data.get('password')
    username = data.get('username', '')
    
    if not email or not password:
        return jsonify({'error': 'Email and password required'}), 400
    
    hashed_password = generate_password_hash(password)
    
    conn = get_db_connection()
    if conn is None:
        return jsonify({'error': 'Database connection failed'}), 500
    
    cursor = conn.cursor()
    try:
        cursor.execute('INSERT INTO users (email, password, username) VALUES (?, ?, ?)',
                      (email, hashed_password, username))
        user_id = cursor.lastrowid
        conn.commit()
        
        session['user_id'] = user_id
        session['user_email'] = email
        
        return jsonify({
            'message': 'Registration successful',
            'user': {
                'id': user_id,
                'email': email,
                'username': username
            }
        })
    except Error as e:
        if e.errno == 1062:  # Duplicate entry error code
            return jsonify({'error': 'Email already exists'}), 400
        return jsonify({'error': str(e)}), 500
    finally:
        cursor.close()
        conn.close()

@app.route('/api/logout', methods=['POST'])
def logout():
    """User logout endpoint"""
    session.clear()
    return jsonify({'message': 'Logout successful'})

@app.route('/api/devices', methods=['GET', 'POST'])
@login_required
def devices():
    """Get all devices or register a new device"""
    conn = get_db_connection()
    if conn is None:
        return jsonify({'error': 'Database connection failed'}), 500
    
    cursor = conn.cursor()
    
    if request.method == 'GET':
        cursor.execute('''
            SELECT * FROM devices WHERE user_id = ? ORDER BY registered_at DESC
        ''', (session['user_id'],))
        devices = cursor.fetchall()
        cursor.close()
        conn.close()
        
        return jsonify(devices)
    
    elif request.method == 'POST':
        data = request.get_json()
        device_id = data.get('device_id', secrets.token_hex(8))
        device_name = data.get('name', 'Unknown Device')
        device_type = data.get('type', 'iot')
        
        try:
            cursor.execute('''
                INSERT INTO devices (device_id, device_name, device_type, user_id)
                VALUES (?, ?, ?, ?)
            ''', (device_id, device_name, device_type, session['user_id']))
            conn.commit()
            
            # Log analytics
            cursor.execute('''
                INSERT INTO analytics (device_id, action, user_id)
                VALUES (?, ?, ?)
            ''', (device_id, 'device_registered', session['user_id']))
            conn.commit()
            
            cursor.close()
            conn.close()
            return jsonify({'message': 'Device registered successfully', 'device_id': device_id})
        except Error as e:
            if e.errno == 1062:
                return jsonify({'error': 'Device ID already exists'}), 400
            return jsonify({'error': str(e)}), 500
        finally:
            cursor.close()
            conn.close()

@app.route('/api/analytics', methods=['GET', 'POST'])
@login_required
def analytics_data():
    """Get analytics data or add new analytics record"""
    conn = get_db_connection()
    if conn is None:
        return jsonify({'error': 'Database connection failed'}), 500
    
    cursor = conn.cursor()
    
    if request.method == 'GET':
        cursor.execute('''
            SELECT * FROM analytics WHERE user_id = ? ORDER BY timestamp DESC LIMIT 50
        ''', (session['user_id'],))
        analytics_data = cursor.fetchall()
        cursor.close()
        conn.close()
        
        return jsonify(analytics_data)
    
    elif request.method == 'POST':
        data = request.get_json()
        device_id = data.get('device_id')
        action = data.get('action')
        
        try:
            cursor.execute('''
                INSERT INTO analytics (device_id, action, user_id)
                VALUES (?, ?, ?)
            ''', (device_id, action, session['user_id']))
            conn.commit()
            cursor.close()
            conn.close()
            
            return jsonify({'message': 'Analytics record added'})
        except Error as e:
            return jsonify({'error': str(e)}), 500
        finally:
            cursor.close()
            conn.close()

@app.route('/api/nft/verify', methods=['POST'])
def verify_nft_api():
    """Verify NFT ownership"""
    data = request.get_json()
    token_id = data.get('token_id')
    owner_address = data.get('owner_address')
    
    conn = get_db_connection()
    if conn is None:
        return jsonify({'error': 'Database connection failed'}), 500
    
    cursor = conn.cursor()
    cursor.execute('''
        SELECT * FROM nft_registry WHERE token_id = ? AND owner_address = ?
    ''', (token_id, owner_address))
    nft = cursor.fetchone()
    cursor.close()
    conn.close()
    
    if nft:
        return jsonify({
            'verified': True,
            'nft': nft
        })
    else:
        return jsonify({
            'verified': False,
            'message': 'NFT not found or ownership mismatch'
        }), 404

@app.route('/api/nft/register', methods=['POST'])
@login_required
def register_nft():
    """Register a new NFT"""
    data = request.get_json()
    token_id = data.get('token_id')
    owner_address = data.get('owner_address')
    purpose = data.get('purpose', 'Unknown')
    
    if not token_id or not owner_address:
        return jsonify({'error': 'Token ID and owner address required'}), 400
    
    conn = get_db_connection()
    if conn is None:
        return jsonify({'error': 'Database connection failed'}), 500
    
    cursor = conn.cursor()
    try:
        cursor.execute('''
            INSERT INTO nft_registry (token_id, owner_address, purpose)
            VALUES (?, ?, ?)
        ''', (token_id, owner_address, purpose))
        conn.commit()
        cursor.close()
        conn.close()
        return jsonify({'message': 'NFT registered successfully'})
    except Error as e:
        if e.errno == 1062:
            return jsonify({'error': 'Token ID already exists'}), 400
        return jsonify({'error': str(e)}), 500
    finally:
        cursor.close()
        conn.close()

@app.route('/api/threats', methods=['GET'])
def get_threats():
    """Get current threats"""
    conn = get_db_connection()
    if conn is None:
        return jsonify({'error': 'Database connection failed'}), 500
    
    cursor = conn.cursor()
    cursor.execute('SELECT * FROM threats ORDER BY detected_at DESC')
    threats = cursor.fetchall()
    cursor.close()
    conn.close()
    
    return jsonify(threats)

@app.route('/api/threats/scan', methods=['POST'])
@login_required
def scan_threats():
    """Run real threat scan (Port Scanner)"""
    import socket
    import threading
    from queue import Queue
    
    target = "127.0.0.1" # Scanning localhost for demo
    open_ports = []
    
    # Common ports to scan for speed
    common_ports = [21, 22, 23, 25, 53, 80, 110, 135, 139, 443, 445, 3306, 3389, 5000, 8080]
    
    def port_scan(port):
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(0.5) # Short timeout
            result = sock.connect_ex((target, port))
            if result == 0:
                open_ports.append(port)
            sock.close()
        except:
            pass

    # fast threading
    threads = []
    for port in common_ports:
        t = threading.Thread(target=port_scan, args=(port,))
        threads.append(t)
        t.start()
        
    for t in threads:
        t.join()
    
    # Generate threat objects from open ports
    real_threats = []
    conn = get_db_connection()
    if conn is None:
        return jsonify({'error': 'Database connection failed'}), 500
        
    cursor = conn.cursor()
    
    try:
        # Clear old "scan" threats for demo
        # cursor.execute("DELETE FROM threats WHERE description LIKE 'Port %'") # Optional
        
        for port in open_ports:
            threat_type = "Port Exposure"
            severity = "medium"
            desc = f"Open port detected: {port}"
            
            if port in [21, 23, 3389]: # FTP, Telnet, RDP
                severity = "high"
                desc += " (Risky Service)"
            
            # Record in DB
            cursor.execute('''
                INSERT INTO threats (threat_type, severity, description)
                VALUES (?, ?, ?)
            ''', (threat_type, severity, desc))
            
            real_threats.append({
                'threat_type': threat_type,
                'severity': severity,
                'description': desc,
                'detected_at': datetime.datetime.now().isoformat()
            })
            
        conn.commit()
        
        # If no ports found, add a "Clean" log or dummy if needed, but let's be real.
        if not real_threats:
             real_threats.append({
                'threat_type': 'System Scan',
                'severity': 'low',
                'description': 'No exposed common ports found on localhost.',
                'detected_at': datetime.datetime.now().isoformat()
            })

        return jsonify({
            'scan_complete': True,
            'threats_found': len(open_ports),
            'threats': real_threats
        })
    except Error as e:
        return jsonify({'error': str(e)}), 500
    finally:
        cursor.close()
        conn.close()

@app.route('/api/chat', methods=['POST'])
def chat():
    """AI Chatbot endpoint"""
    data = request.get_json()
    message = data.get('message', '').lower()
    
    # Simple response logic
    responses = {
        'hello': "Hello! I'm SecureChain AI Assistant. How can I help you with blockchain security today?",
        'hi': "Hi there! I'm here to help you navigate SecureChain's security features.",
        'help': "I can help you with: threat scanning, device registration, NFT verification, and general platform guidance.",
        'features': "SecureChain offers: AI Threat Detection, IoT Trust Registrar, NFT Cert Validator, Quantum Encryption, and more!",
        'services': "Our services include: Threat Scanning, Device Registration, NFT Verification, Risk Scoring, and Security Analytics."
    }
    
    response = responses.get(message, "I'm still learning! For now, I can help explain our features and services. Try asking about 'threat scanning' or 'NFT verification'.")
    
    return jsonify({'response': response})

@app.route('/api/wallet/connect', methods=['POST'])
@login_required
def connect_wallet_api():
    """Connect wallet endpoint - Saves to DB"""
    data = request.get_json()
    wallet_address = data.get('wallet_address')
    chain_id = data.get('chainId', 1)
    
    if not wallet_address:
        return jsonify({'error': 'Wallet address required'}), 400
    
    # Save to DB
    conn = get_db_connection()
    if conn:
        cursor = conn.cursor()
        try:
            user_id = session.get('user_id')
            cursor.execute('INSERT OR REPLACE INTO connected_wallets (user_id, wallet_address, chain_id) VALUES (?, ?, ?)',
                           (user_id, wallet_address, chain_id))
            conn.commit()
            conn.close()
        except Exception as e:
            print(f"Wallet DB Error: {e}")
            
    return jsonify({
        'connected': True,
        'wallet_address': wallet_address,
        'message': 'Wallet connected successfully'
    })

@app.route('/api/system/status')
def system_status():
    """Get system status"""
    conn = get_db_connection()
    if conn is None:
        return jsonify({'error': 'Database connection failed'}), 500
    
    cursor = conn.cursor()
    
    # Get counts
    cursor.execute('SELECT COUNT(*) FROM users')
    users_count = cursor.fetchone()[0]
    
    cursor.execute('SELECT COUNT(*) FROM devices')
    devices_count = cursor.fetchone()[0]
    
    cursor.execute('SELECT COUNT(*) FROM threats WHERE status = "active"')
    threats_count = cursor.fetchone()[0]
    
    cursor.execute('SELECT COUNT(*) FROM nft_registry')
    nfts_count = cursor.fetchone()[0]
    
    cursor.close()
    conn.close()
    
    return jsonify({
        'status': 'operational',
        'services': {
            'ai_engine': 'operational',
            'blockchain_ledger': 'operational',
            'iot_registrar': 'operational',
            'quantum_encryption': 'operational'
        },
        'metrics': {
            'total_users': users_count,
            'registered_devices': devices_count,
            'active_threats': threats_count,
            'verified_nfts': nfts_count
        },
        'last_updated': datetime.datetime.now().isoformat()
    })

@app.route('/api/blockchain/explorer', methods=['POST'])
def blockchain_explorer():
    """Blockchain explorer endpoint - DB Backed"""
    data = request.get_json()
    query = data.get('query', '').strip()
    
    conn = get_db_connection()
    if not conn:
        return jsonify({'error': 'DB Connection failed'}), 500
    
    cursor = conn.cursor()
    
    if query:
        # Search by hash or height
        if query.isdigit():
             cursor.execute('SELECT height, hash, transactions, timestamp FROM blocks WHERE height = ?', (int(query),))
        else:
             cursor.execute('SELECT height, hash, transactions, timestamp FROM blocks WHERE hash = ?', (query,))
        rows = cursor.fetchall()
    else:
        # Default: Latest 10 blocks
        cursor.execute('SELECT height, hash, transactions, timestamp FROM blocks ORDER BY height DESC LIMIT 10')
        rows = cursor.fetchall()
        
    conn.close()
    
    blocks = []
    for r in rows:
        blocks.append({
            'index': r['height'],
            'hash': r['hash'],
            'transactions': r['transactions'],
            'timestamp': r['timestamp']
        })
    
    return jsonify(blocks)




@app.route('/api/generate-certificate', methods=['POST'])
@login_required
def generate_certificate():
    """Generate a new e-certificate"""
    data = request.get_json()
    name = data.get('name')
    course = data.get('course')
    date = data.get('date')
    issuer = data.get('issuer', 'SecureChain Academy')

    if not name or not course:
        return jsonify({'error': 'Name and course required'}), 400

    import uuid
    certificate_id = str(uuid.uuid4())

    conn = get_db_connection()
    if conn is None:
        return jsonify({'error': 'Database connection failed'}), 500
    
    cursor = conn.cursor()
    try:
        cursor.execute('''
            INSERT INTO certificates (id, name, course, date, issuer)
            VALUES (?, ?, ?, ?, ?)
        ''', (certificate_id, name, course, date, issuer))
        conn.commit()

        certificate = {
            'id': certificate_id,
            'name': name,
            'course': course,
            'date': date,
            'issuer': issuer
        }

        return jsonify({
            'success': True,
            'certificate': certificate,
            'message': 'Certificate generated successfully'
        })
    except Error as e:
        return jsonify({'error': str(e)}), 500
    finally:
        cursor.close()
        conn.close()

@app.route('/api/certificates', methods=['GET'])
@login_required
def get_certificates():
    """Get all certificates for the user"""
    conn = get_db_connection()
    if conn is None:
        return jsonify({'error': 'Database connection failed'}), 500
    
    cursor = conn.cursor()
    cursor.execute('SELECT * FROM certificates ORDER BY created_at DESC')
    certificates = cursor.fetchall()
    cursor.close()
    conn.close()

    return jsonify(certificates)

@app.route('/api/risk/assess', methods=['POST'])
@login_required
def assess_risk():
    """Assess risk for an asset"""
    data = request.get_json()
    asset_id = data.get('asset_id')

    if not asset_id:
        return jsonify({'error': 'Asset ID required'}), 400

    # Mock risk assessment logic
    import random
    score = random.randint(10, 95)

    analysis = "Risk assessment completed. "
    if score > 70:
        analysis += "High risk detected. Immediate action recommended."
    elif score > 40:
        analysis += "Medium risk level. Monitor closely."
    else:
        analysis += "Low risk profile. Maintain current security measures."

    return jsonify({
        'asset_id': asset_id,
        'score': score,
        'analysis': analysis,
        'timestamp': datetime.datetime.now().isoformat()
    })

# === Certificate Download Route ===
@app.route('/api/download-certificate')
@login_required
def download_certificate():
    """Generate and download SSL certificate with one click"""
    try:
        # Generate certificate using OpenSSL
        subprocess.run([
            'openssl', 'req', '-x509', '-newkey', 'rsa:2048',
            '-keyout', 'key.pem', '-out', 'cert.pem',
            '-days', '365', '-nodes',
            '-subj', '/C=US/ST=State/L=City/O=SecureChain/CN=securechain.local'
        ], check=True, capture_output=True)

        # Read the generated certificate
        with open('cert.pem', 'rb') as f:
            cert_data = f.read()

        # Clean up temporary files
        if os.path.exists('cert.pem'):
            os.remove('cert.pem')
        if os.path.exists('key.pem'):
            os.remove('key.pem')

        # Create download response
        return send_file(
            BytesIO(cert_data),
            as_attachment=True,
            download_name='securechain_certificate.pem',
            mimetype='application/x-pem-file'
        )

    except subprocess.CalledProcessError as e:
        return jsonify({'error': f'Certificate generation failed: {e.stderr.decode()}'}), 500
    except Exception as e:
        return jsonify({'error': f'Unexpected error: {str(e)}'}), 500

@app.route('/certificate')
@login_required
def certificate_page():
    return render_template('certificate.html', logged_in=True, user_email=session.get('user'))

# Error handlers
@app.errorhandler(404)
def not_found(error):
    return jsonify({'error': 'Endpoint not found'}), 404

@app.errorhandler(500)
def internal_error(error):
    return jsonify({'error': 'Internal server error'}), 500

if __name__ == '__main__':
    # Production: run with `gunicorn app:app` — never use the Werkzeug dev server in prod
    socketio.run(app, debug=os.getenv("FLASK_DEBUG", "0") == "1", host='127.0.0.1', port=5000)
