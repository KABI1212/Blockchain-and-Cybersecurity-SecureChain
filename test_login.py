import json
import threading
import time
from app import app
import secrets

def test_login_backend():
    print("Testing backend login...")
    with app.test_client() as client:
        # 1. Test Login Success (Existing User)
        response = client.post('/api/login', 
                               json={'email': 'kabileshk702@gmail.com', 'password': 'Kabi@1212@1212'})
        print(f"Login Response: {response.status_code}")
        if response.status_code == 200:
            print("Login SUCCESS")
        else:
            print("Login FAILED")

        # 2. Test Login Failure (Wrong Password)
        response = client.post('/api/login', 
                               json={'email': 'user@example.com', 'password': 'WrongPassword'})
        print(f"Login Fail Test Response: {response.status_code} (Expected 401)")
        if response.status_code == 401:
            print("Login Failure Test SUCCESS (Correctly rejected)")
        else:
            print("Login Failure Test FAILED")

        # 3. Test Implicit Signup (New User)
        new_email = f"newuser_{secrets.token_hex(4)}@test.com"
        print(f"Testing Implicit Signup for {new_email}...")
        response = client.post('/api/login',
                               json={'email': new_email, 'password': ''})
        print(f"Implicit Signup Response: {response.status_code}")
        if response.status_code == 200:
            data = response.get_json()
            if data['user']['email'] == new_email:
                print("Implicit Signup SUCCESS")
            else:
                print("Implicit Signup FAILED (Email mismatch)")
        else:
            print(f"Implicit Signup FAILED: {response.get_json()}")

if __name__ == '__main__':
    test_login_backend()
