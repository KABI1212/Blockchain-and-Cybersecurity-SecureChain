import sqlite3
from werkzeug.security import generate_password_hash
import os

DB_NAME = 'securechain.db'

def populate_db():
    print(f"Connecting to {DB_NAME}...")
    conn = sqlite3.connect(DB_NAME)
    cursor = conn.cursor()

    # Drop existing tables to ensure schema match
    print("Dropping old tables...")
    cursor.execute("DROP TABLE IF EXISTS connected_wallets")
    cursor.execute("DROP TABLE IF EXISTS blocks")
    cursor.execute("DROP TABLE IF EXISTS risk_assessments")
    cursor.execute("DROP TABLE IF EXISTS analytics")
    cursor.execute("DROP TABLE IF EXISTS devices")
    cursor.execute("DROP TABLE IF EXISTS threats")
    cursor.execute("DROP TABLE IF EXISTS nft_registry")
    cursor.execute("DROP TABLE IF EXISTS certificates")
    cursor.execute("DROP TABLE IF EXISTS users")

    # Recreate Users table (Schema from app.py)
    print("Creating users table...")
    cursor.execute('''CREATE TABLE IF NOT EXISTS users
                     (id INTEGER PRIMARY KEY AUTOINCREMENT,
                      email VARCHAR(255) UNIQUE NOT NULL,
                      password VARCHAR(255) NOT NULL,
                      username VARCHAR(255),
                      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)''')

    # Sample Users
    users = [
        ('admin@securechain.com', 'Admin@123', 'AdminUser'),
        ('user@example.com', 'User@123', 'RegularUser'),
        ('test@test.com', 'Test@123', 'TestUser')
    ]

    print("Inserting users...")
    user_ids = []
    for email, password, username in users:
        hashed_password = generate_password_hash(password)
        try:
            cursor.execute('INSERT INTO users (email, password, username) VALUES (?, ?, ?)',
                           (email, hashed_password, username))
            user_ids.append(cursor.lastrowid)
            print(f"User Added: {email}")
        except sqlite3.IntegrityError:
            print(f"User already exists: {email}")
            # Get ID of existing user
            cursor.execute('SELECT id FROM users WHERE email = ?', (email,))
            user_ids.append(cursor.fetchone()[0])

    # --- Populate Devices ---
    print("Populating Devices...")
    cursor.execute('''CREATE TABLE IF NOT EXISTS devices
                     (id INTEGER PRIMARY KEY AUTOINCREMENT,
                      device_id VARCHAR(255) UNIQUE NOT NULL,
                      device_name VARCHAR(255) NOT NULL,
                      device_type VARCHAR(50) NOT NULL,
                      status VARCHAR(20) DEFAULT 'online',
                      registered_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                      user_id INT,
                      FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE)''')

    devices = [
        ('CAM-001', 'Front Door Camera', 'camera', 'online', user_ids[1]),
        ('SENS-002', 'Living Room Youtube Sensor', 'sensor', 'online', user_ids[1]),
        ('LOCK-003', 'Smart Lock', 'lock', 'offline', user_ids[1]),
        ('THERM-004', 'Thermostat', 'sensor', 'maintenance', user_ids[0]),
        ('GW-005', 'Main Gateway', 'gateway', 'online', user_ids[0])
    ]

    for d_id, d_name, d_type, status, u_id in devices:
        try:
            cursor.execute('INSERT INTO devices (device_id, device_name, device_type, status, user_id) VALUES (?, ?, ?, ?, ?)',
                           (d_id, d_name, d_type, status, u_id))
        except sqlite3.IntegrityError:
            pass # Skip duplicates

    # --- Populate Threats ---
    print("Populating Threats...")
    cursor.execute('''CREATE TABLE IF NOT EXISTS threats
                     (id INTEGER PRIMARY KEY AUTOINCREMENT,
                      threat_type VARCHAR(100) NOT NULL,
                      severity VARCHAR(20) NOT NULL,
                      description TEXT,
                      detected_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                      status VARCHAR(20) DEFAULT 'active')''')

    threats = [
        ('DDoS Attack', 'high', 'Volumetric attack detected from IP block 192.168.x.x', 'active'),
        ('Malware', 'critical', 'Ransomware signature match on file server', 'active'),
        ('Phishing', 'medium', 'Suspicious email campaign targeting HR', 'active'),
        ('Unauthorized Access', 'high', 'Multiple failed login attempts on Admin account', 'investigating'),
        ('IoT Vulnerability', 'low', 'Outdated firmware on CAM-001', 'resolved')
    ]

    for t_type, severity, desc, status in threats:
         cursor.execute('INSERT INTO threats (threat_type, severity, description, status) VALUES (?, ?, ?, ?)',
                        (t_type, severity, desc, status))

    # --- Populate NFTs ---
    print("Populating NFTs...")
    cursor.execute('''CREATE TABLE IF NOT EXISTS nft_registry
                     (id INTEGER PRIMARY KEY AUTOINCREMENT,
                      token_id VARCHAR(255) UNIQUE NOT NULL,
                      owner_address VARCHAR(255) NOT NULL,
                      purpose TEXT,
                      verified BOOLEAN DEFAULT TRUE,
                      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)''')

    nfts = [
        ('NFT-DEMO-001', '0x123...abc', 'Digital Identity'),
        ('NFT-CERT-002', '0x456...def', 'University Degree'),
        ('NFT-ASSET-003', '0x789...ghi', 'Property Deed')
    ]

    for token, owner, purpose in nfts:
        try:
            cursor.execute('INSERT INTO nft_registry (token_id, owner_address, purpose) VALUES (?, ?, ?)',
                           (token, owner, purpose))
        except sqlite3.IntegrityError:
            pass

    # --- Populate Certificates ---
    print("Populating Certificates...")
    cursor.execute('''CREATE TABLE IF NOT EXISTS certificates
                     (id VARCHAR(255) PRIMARY KEY,
                      name VARCHAR(255) NOT NULL,
                      course VARCHAR(255) NOT NULL,
                      date VARCHAR(100) NOT NULL,
                      issuer VARCHAR(255) NOT NULL,
                      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)''')
    
    import uuid
    certs = [
        (str(uuid.uuid4()), 'John Doe', 'Blockchain Fundamentals', '2023-10-15', 'SecureChain Academy'),
        (str(uuid.uuid4()), 'Jane Smith', 'Advanced Cyber Security', '2023-11-20', 'SecureChain Academy')
    ]
    
    for c_id, name, course, date, issuer in certs:
        try:
            cursor.execute('INSERT INTO certificates (id, name, course, date, issuer) VALUES (?, ?, ?, ?, ?)',
                        (c_id, name, course, date, issuer))
        except sqlite3.IntegrityError:
            pass

    # --- Populate Analytics ---
    print("Populating Analytics...")
    cursor.execute('''CREATE TABLE IF NOT EXISTS analytics
                     (id INTEGER PRIMARY KEY AUTOINCREMENT,
                      device_id VARCHAR(255),
                      action VARCHAR(255) NOT NULL,
                      timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                      user_id INT,
                      FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE)''')
    
    # Just insert some dummy logs
    actions = ['login', 'logout', 'view_dashboard', 'scan_threats', 'register_device']
    import random
    for i in range(20):
        action = random.choice(actions)
        u_id = random.choice(user_ids)
        d_id = None
        if action == 'register_device':
            d_id = f"DEV-{random.randint(100, 999)}"
        
        cursor.execute('INSERT INTO analytics (device_id, action, user_id) VALUES (?, ?, ?)',
                       (d_id, action, u_id))

    # --- Populate Blockchain Data ---
    print("Populating Blockchain Data...")
    cursor.execute('''CREATE TABLE IF NOT EXISTS blocks
                     (height INTEGER PRIMARY KEY,
                      hash VARCHAR(64) UNIQUE NOT NULL,
                      transactions INTEGER DEFAULT 0,
                      timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP)''')
    
    # Insert some initial blocks
    import secrets
    import datetime
    base_time = datetime.datetime.now()
    for i in range(1000, 1010):
        b_hash = secrets.token_hex(32)
        tx_count = random.randint(0, 50)
        time_offset = base_time - datetime.timedelta(minutes=(1010 - i) * 10)
        cursor.execute('INSERT OR IGNORE INTO blocks (height, hash, transactions, timestamp) VALUES (?, ?, ?, ?)',
                       (i, b_hash, tx_count, time_offset))

    # --- Populate Wallet Data ---
    print("Populating Wallet Data...")
    cursor.execute('''CREATE TABLE IF NOT EXISTS connected_wallets
                     (id INTEGER PRIMARY KEY AUTOINCREMENT,
                      user_id INT,
                      wallet_address VARCHAR(255) UNIQUE NOT NULL,
                      chain_id INT DEFAULT 1,
                      connected_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                      FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE)''')
                      
    if user_ids:
        cursor.execute('INSERT OR IGNORE INTO connected_wallets (user_id, wallet_address) VALUES (?, ?)',
                       (user_ids[0], '0xAdminWallet123456789'))

    # --- Populate Risk Assessments ---
    print("Populating Risk Assessments...")
    cursor.execute('''CREATE TABLE IF NOT EXISTS risk_assessments
                     (id INTEGER PRIMARY KEY AUTOINCREMENT,
                      asset_id VARCHAR(255) NOT NULL,
                      score INTEGER NOT NULL,
                      level VARCHAR(20) NOT NULL,
                      assessed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP)''')
                      
    cursor.execute("INSERT INTO risk_assessments (asset_id, score, level) VALUES ('SERVER-01', 85, 'high')")
    cursor.execute("INSERT INTO risk_assessments (asset_id, score, level) VALUES ('DB-MAIN', 20, 'low')")

    conn.commit()
    print("Database populated successfully with ALL feature data.")
    conn.close()

if __name__ == '__main__':
    populate_db()
