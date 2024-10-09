## Example #1
### Code

Here’s a Python code example with several security vulnerabilities and issues. After the code, I’ll go over the key problems so you can compare them with your findings. Let’s dive in:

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

This should give you a good basis for understanding the vulnerabilities and how to address them. Let me know if you’d like to go deeper into any of these points or if you’d like a different type of example!