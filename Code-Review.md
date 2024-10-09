## API and Database Operations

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

## A web application that handles user data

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

## API that interacts with a file system and executes shell commands

Here’s another example Python script, this time simulating an API that interacts with a file system and executes shell commands. This example includes various security vulnerabilities related to file handling, command injection, and error handling.

```python
import os
from flask import Flask, request, jsonify

app = Flask(__name__)

@app.route('/list_files', methods=['GET'])
def list_files():
    directory = request.args.get('directory', '/tmp')
   
    # Directory traversal vulnerability
    if not os.path.isdir(directory):
        return jsonify({'error': 'Directory not found'}), 404

    files = os.listdir(directory)
    return jsonify({'files': files})

@app.route('/view_file', methods=['GET'])
def view_file():
    filename = request.args.get('filename')
   
    # No file validation, allowing path traversal and file exposure
    if not filename:
        return jsonify({'error': 'Filename is required'}), 400
   
    try:
        with open(filename, 'r') as file:
            content = file.read()
    except FileNotFoundError:
        return jsonify({'error': 'File not found'}), 404

    return jsonify({'content': content})

@app.route('/execute', methods=['POST'])
def execute():
    command = request.form.get('command')
   
    # Command injection vulnerability
    if not command:
        return jsonify({'error': 'Command is required'}), 400
   
    output = os.popen(command).read()
    return jsonify({'output': output})

@app.route('/upload', methods=['POST'])
def upload():
    file = request.files['file']
    upload_dir = '/var/www/uploads/'
   
    # Insecure file upload, allowing arbitrary file uploads
    file.save(os.path.join(upload_dir, file.filename))
    return jsonify({'status': 'File uploaded successfully'})

@app.route('/delete_file', methods=['POST'])
def delete_file():
    filename = request.form.get('filename')
   
    # Unsafe file deletion, with no validation
    if not filename:
        return jsonify({'error': 'Filename is required'}), 400

    os.remove(filename)
    return jsonify({'status': 'File deleted successfully'})

if __name__ == '__main__':
    app.run(debug=True)
```

### Code Review Analysis
Here are the key security issues identified in this code:

1. **Directory Traversal Vulnerability** (`list_files` function):
   - The code allows arbitrary directory listing without restricting to a safe, predefined directory. This can lead to directory traversal attacks.
   - **Solution**: Validate the `directory` input, allowing only trusted directories or using a hardcoded path. Avoid using user input directly for filesystem operations.

2. **Path Traversal Vulnerability** (`view_file` function):
   - The `filename` parameter is used directly to open a file, allowing attackers to access sensitive files through path traversal.
   - **Solution**: Sanitize the `filename` input by checking for dangerous characters like `..` and `/`. You could also restrict file access to a specific directory and validate filenames against it.

3. **Command Injection Vulnerability** (`execute` function):
   - The code directly passes user input to `os.popen()`, which can be exploited to run arbitrary commands on the server.
   - **Solution**: Avoid using `os.popen()` with user input. Use libraries like `subprocess` with `subprocess.run()` and carefully validate input if external commands are required.

4. **Insecure File Upload** (`upload` function):
   - Files are uploaded without any validation, potentially allowing malicious files (e.g., scripts) to be uploaded and executed.
   - **Solution**: Validate the file type and extension, and consider implementing a quarantine or scanning process. You should also restrict uploaded files to non-executable directories.

5. **Unsafe File Deletion** (`delete_file` function):
   - The code takes user input to delete a file without validating the path, which can lead to deletion of unintended or critical files.
   - **Solution**: Restrict file deletion to a specific directory and validate the `filename` input to ensure it is a permitted file. Also, consider logging deletion attempts.

6. **No Input Validation or Sanitization**:
   - Across various endpoints, user input is not validated or sanitized, which introduces multiple attack vectors.
   - **Solution**: Ensure that all inputs are validated and sanitized according to their expected format. Avoid allowing arbitrary strings for file paths or commands.

7. **Exposure of Sensitive Information** (`view_file` function):
   - The application can potentially expose sensitive files or information through the `view_file` endpoint.
   - **Solution**: Restrict access to non-sensitive files only and validate filenames.

8. **Use of `os.popen()` for Command Execution**:
   - In addition to command injection, using `os.popen()` is generally unsafe for command execution in web applications.
   - **Solution**: If external commands must be executed, use `subprocess.run()` with argument lists to avoid shell injection risks.

## User management system with a simple REST API

Here’s another example Python script, this time involving a user management system with a simple REST API that allows users to register, log in, and update their profiles. This example includes vulnerabilities related to authentication, authorization, and data exposure.

```python
import jwt
import hashlib
from flask import Flask, request, jsonify
import sqlite3

app = Flask(__name__)
SECRET_KEY = 'verysecretkey'

def init_db():
    conn = sqlite3.connect('users.db')
    cursor = conn.cursor()
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE,
            password TEXT,
            email TEXT
        )
    ''')
    conn.commit()
    conn.close()

@app.route('/register', methods=['POST'])
def register():
    username = request.json.get('username')
    password = request.json.get('password')
    email = request.json.get('email')
   
    # Using SHA1, which is weak for password hashing
    hashed_password = hashlib.sha1(password.encode()).hexdigest()

    conn = sqlite3.connect('users.db')
    cursor = conn.cursor()
   
    # No email validation or password strength checking
    cursor.execute("INSERT INTO users (username, password, email) VALUES (?, ?, ?)",
                   (username, hashed_password, email))
    conn.commit()
    conn.close()
   
    return jsonify({'status': 'User registered successfully'})

@app.route('/login', methods=['POST'])
def login():
    username = request.json.get('username')
    password = request.json.get('password')

    hashed_password = hashlib.sha1(password.encode()).hexdigest()

    conn = sqlite3.connect('users.db')
    cursor = conn.cursor()
   
    # Authentication bypass potential if SHA1 collisions occur
    cursor.execute("SELECT * FROM users WHERE username = ? AND password = ?",
                   (username, hashed_password))
    user = cursor.fetchone()
    conn.close()

    if user:
        # No expiration or secure claims in JWT
        token = jwt.encode({'username': username}, SECRET_KEY, algorithm='HS256')
        return jsonify({'token': token})
    else:
        return jsonify({'error': 'Invalid credentials'}), 401

@app.route('/update_profile', methods=['POST'])
def update_profile():
    token = request.headers.get('Authorization')
   
    # No proper token verification or expiration check
    if not token:
        return jsonify({'error': 'Token is required'}), 401
   
    decoded_token = jwt.decode(token, SECRET_KEY, algorithms=['HS256'])
    username = decoded_token['username']

    email = request.json.get('email')

    conn = sqlite3.connect('users.db')
    cursor = conn.cursor()
   
    # Lack of role-based access control and email validation
    cursor.execute("UPDATE users SET email = ? WHERE username = ?", (email, username))
    conn.commit()
    conn.close()
   
    return jsonify({'status': 'Profile updated successfully'})

@app.route('/list_users', methods=['GET'])
def list_users():
    # No authentication or authorization for listing users
    conn = sqlite3.connect('users.db')
    cursor = conn.cursor()
    cursor.execute("SELECT username, email FROM users")
    users = cursor.fetchall()
    conn.close()
   
    return jsonify({'users': users})

if __name__ == '__main__':
    init_db()
    app.run(debug=True)
```

### Code Review Analysis
Here are the main security vulnerabilities identified in this code:

1. **Weak Password Hashing Algorithm** (`register` and `login` functions):
   - SHA-1 is used for hashing passwords, which is insecure and susceptible to collisions.
   - **Solution**: Use a strong password hashing algorithm, like bcrypt, Argon2, or PBKDF2, which is more secure and designed for storing passwords.

2. **No Password Strength Validation** (`register` function):
   - The code does not enforce any password strength requirements, allowing weak passwords.
   - **Solution**: Implement password strength validation, such as requiring a minimum length, and a mix of uppercase, lowercase, numbers, and special characters.

3. **Insecure JWT Usage** (`login` function):
   - JWTs are generated without expiration (`exp`) or other standard claims (like `iat`, `nbf`), which makes them easy to abuse.
   - **Solution**: Add expiration and other claims to the JWT, and consider using a stronger algorithm (e.g., RS256) with a private key for signing.

4. **Lack of Secure Token Validation** (`update_profile` function):
   - The code doesn’t verify that the JWT token is unexpired and valid. Additionally, there’s no check to ensure the token hasn’t been revoked.
   - **Solution**: Ensure tokens have expiration claims, validate the claims on each request, and consider implementing a token revocation mechanism.

5. **No Role-Based Access Control (RBAC)** (`update_profile` and `list_users` functions):
   - There’s no check for user roles or permissions when updating profiles or listing users, potentially exposing user data to unauthorized access.
   - **Solution**: Implement RBAC to enforce user roles and permissions, ensuring only authorized users can perform specific actions.

6. **Insecure Data Exposure** (`list_users` function):
   - The `list_users` endpoint allows anyone to list user data without any authentication or authorization.
   - **Solution**: Restrict access to sensitive endpoints by implementing proper authentication and authorization checks.

7. **Lack of Email Validation** (`register` and `update_profile` functions):
   - The email field is not validated, allowing invalid email addresses to be registered or updated.
   - **Solution**: Add email format validation to ensure that only valid email addresses are accepted.

8. **Potential SQL Injection Risk**:
   - Although parameterized queries are used, it’s essential to maintain this practice and avoid direct concatenation in future updates.
   - **Solution**: Continue to use parameterized queries consistently to avoid SQL injection risks.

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