## Example 01: API and Database Operations

Here’s a Python code example with several security vulnerabilities and issues. Let’s dive in:

```python
import sqlite3
import requests
from cryptography.fernet import Fernet
import jwt

def get_db_connection():
    conn = sqlite3.connect('user_data.db')
    return conn

def create_user(username, password):
    conn = get_db_connection()
    cursor = conn.cursor()
   
    # Passwords are stored in plaintext - bad practice!
    cursor.execute(f"INSERT INTO users (username, password) VALUES ('{username}', '{password}')")
   
    conn.commit()
    conn.close()

def login(username, password):
    conn = get_db_connection()
    cursor = conn.cursor()

    # SQL Injection vulnerability
    cursor.execute(f"SELECT * FROM users WHERE username = '{username}' AND password = '{password}'")
    user = cursor.fetchone()
    conn.close()

    if user:
        # Using JWTs without validation
        token = jwt.encode({'user': username}, 'secret_key', algorithm='HS256')
        return token
    return None

def fetch_api_data(url):
    # No input validation, allows potential SSRF
    response = requests.get(url)
    return response.content

def decrypt_sensitive_data(encrypted_data, key):
    # Improper key handling, key stored as plaintext
    f = Fernet(key)
    decrypted_data = f.decrypt(encrypted_data)
    return decrypted_data

def process_request(data):
    if "api_key" in data:
        # Sensitive data in logs - insecure logging
        print(f"Processing request with API Key: {data['api_key']}")
    # Weak session identifier
    session_id = Fernet.generate_key().decode()
    return session_id
```

### Code Review Analysis
Here are the key security issues in this code:

1. **Plaintext Password Storage** (`create_user` function):
   - The code stores passwords directly in plaintext. This is insecure because if the database is compromised, all passwords are immediately exposed.
   - **Solution**: Use a secure hashing algorithm like bcrypt or Argon2 to hash passwords before storing them.

2. **SQL Injection Vulnerability** (`login` function):
   - The code directly concatenates user inputs (`username` and `password`) into the SQL query, making it vulnerable to SQL injection.
   - **Solution**: Use parameterized queries to safely handle user inputs. For example: `cursor.execute("SELECT * FROM users WHERE username = ? AND password = ?", (username, password))`.

3. **Insecure JWT Handling** (`login` function):
   - The code uses JWTs without any validation or expiration handling, making it easy for attackers to tamper with tokens.
   - **Solution**: Use a secure, randomly generated secret key and include an expiration claim (like `exp`) to control token lifetime. Consider signing with RS256 using a private key for added security.

4. **Server-Side Request Forgery (SSRF)** (`fetch_api_data` function):
   - This function does not validate the `url` parameter, allowing potential SSRF attacks where an attacker could control the URL and make internal network requests.
   - **Solution**: Validate and sanitize URLs, restricting requests to known and trusted domains.

5. **Improper Key Management** (`decrypt_sensitive_data` function):
   - The `key` parameter is directly passed and used, likely stored insecurely or passed from an insecure source.
   - **Solution**: Use secure key management practices like storing keys in an environment variable, secure vault, or dedicated key management system (KMS).

6. **Insecure Logging** (`process_request` function):
   - Sensitive information (`api_key`) is logged in plaintext, which could expose it in logs if they are accessible.
   - **Solution**: Avoid logging sensitive data. Redact or mask sensitive information if necessary.

7. **Weak Session Identifier** (`process_request` function):
   - The code uses `Fernet.generate_key()` to create a session ID, which is not intended as a session identifier and is not appropriate for secure session management.
   - **Solution**: Use a secure, randomly generated identifier with sufficient entropy. Consider using an established library for session management.

## Example 02: A web application that handles user data

Here’s another example Python script, this time focusing on a web application that handles user data. This code includes various security flaws, particularly around input handling, authorization, and session management.

```python
from flask import Flask, request, jsonify, redirect, url_for
import hashlib
import os
import json
import random

app = Flask(__name__)
app.secret_key = 'simple_secret'  # Weak secret key

users = {"admin": "5f4dcc3b5aa765d61d8327deb882cf99"}  # MD5 hash of "password"

@app.route('/register', methods=['POST'])
def register():
    username = request.form['username']
    password = request.form['password']

    # Weak hash function (MD5) for password storage
    hashed_password = hashlib.md5(password.encode()).hexdigest()
    users[username] = hashed_password

    return jsonify({'status': 'User registered successfully'})

@app.route('/login', methods=['POST'])
def login():
    username = request.form['username']
    password = request.form['password']

    hashed_password = hashlib.md5(password.encode()).hexdigest()

    # Insecure comparison, susceptible to timing attacks
    if users.get(username) == hashed_password:
        # Session fixation vulnerability
        session_id = request.cookies.get('session_id', str(random.randint(1000, 9999)))
        response = jsonify({'status': 'Login successful'})
        response.set_cookie('session_id', session_id)  # No secure or HttpOnly flags

        return response
    else:
        return jsonify({'status': 'Invalid credentials'}), 401

@app.route('/profile')
def profile():
    session_id = request.cookies.get('session_id')
   
    # No user authorization checks
    if not session_id:
        return redirect(url_for('login'))
   
    with open('user_data.json', 'r') as file:
        data = json.load(file)
       
    # Data leakage through lack of access control
    return jsonify(data)

@app.route('/admin/delete_user', methods=['POST'])
def delete_user():
    # Missing authorization for admin actions
    username = request.form['username']
   
    if username in users:
        del users[username]
        return jsonify({'status': 'User deleted'})
    else:
        return jsonify({'status': 'User not found'}), 404

if __name__ == '__main__':
    app.run(debug=True)
```

### Code Review Analysis
Here are the main security vulnerabilities in this example:

1. **Weak Password Hashing** (`register` and `login` functions):
   - Passwords are hashed using MD5, which is insecure and prone to collision attacks.
   - **Solution**: Use a more secure hashing algorithm, like bcrypt, Argon2, or PBKDF2, which are designed for password storage and provide more resistance against brute-force attacks.

2. **Insecure Secret Key** (`app.secret_key`):
   - The secret key is weak and hard-coded, making it easy to guess.
   - **Solution**: Use a sufficiently complex and randomly generated key, and store it securely (e.g., in an environment variable).

3. **Susceptible to Timing Attacks** (`login` function):
   - The comparison between stored and provided password hashes is not protected against timing attacks.
   - **Solution**: Use a constant-time comparison function, such as `hmac.compare_digest`, to prevent attackers from gaining insight into the time taken to compare strings.

4. **Session Fixation** (`login` function):
   - The application uses a weak session ID based on a simple random integer, and it allows session IDs to be reused.
   - **Solution**: Generate a new, secure session ID for each login and set secure attributes on the cookie (e.g., `HttpOnly` and `Secure`).

5. **Lack of Secure Cookie Flags** (`login` function):
   - The session ID cookie lacks both the `HttpOnly` and `Secure` flags, making it vulnerable to theft via JavaScript and transmission over unencrypted connections.
   - **Solution**: Set both `HttpOnly=True` and `Secure=True` flags on cookies, especially for session management.

6. **Missing Authorization Checks** (`profile` function):
   - The code does not verify if the user is authorized to view the profile information, potentially allowing unauthorized access.
   - **Solution**: Implement role-based access controls (RBAC) to ensure users can only access their own data and perform actions within their permissions.

7. **Lack of Access Control on Sensitive Data** (`profile` function):
   - Sensitive user data is retrieved and exposed without validation or access control checks, which could lead to data leakage.
   - **Solution**: Restrict access to sensitive data based on user roles and permissions, and limit the information returned to only what the user is authorized to view.

8. **No Authorization Check for Admin Actions** (`delete_user` function):
   - The `delete_user` function does not check if the requester is an admin, allowing any user to delete accounts.
   - **Solution**: Implement strict access control checks to ensure only authorized users can perform sensitive actions like account deletion.

## Example 03
## Example 04
## Example 05
## Example 06
## Example 07
## Example 08
## Example 09
## Example 10
## Example 11
## Example 12
## Example 13
## Example 14
## Example 15
## Example 16
## Example 17
## Example 18