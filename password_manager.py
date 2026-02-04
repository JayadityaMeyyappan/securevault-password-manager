"""
Password Management Module
"""
import os
import json
import base64
import hashlib
import time
from security import Security

class PasswordStack:
    def __init__(self, max_size=5):
        self.stack = []
        self.max_size = max_size
    def push(self, item):
        self.stack.append(item)
        if len(self.stack) > self.max_size:
            self.stack.pop(0)
    def pop(self):
        return self.stack.pop() if self.stack else None
    def get_all(self):
        return self.stack.copy()

class SimpleEncryptor:
    @staticmethod
    def _derive_key(username, master_password):
        key_material = f"{username}:{master_password}".encode('utf-8')
        return hashlib.sha256(key_material).digest()
    @staticmethod
    def encrypt(text, key):
        text_bytes = text.encode('utf-8')
        encrypted = bytearray()
        key_length = len(key)
        for i, byte in enumerate(text_bytes):
            encrypted.append(byte ^ key[i % key_length])
        return base64.b64encode(encrypted).decode('utf-8')
    @staticmethod
    def decrypt(encrypted_text, key):
        try:
            encrypted_bytes = base64.b64decode(encrypted_text.encode('utf-8'))
            decrypted = bytearray()
            key_length = len(key)
            for i, byte in enumerate(encrypted_bytes):
                decrypted.append(byte ^ key[i % key_length])
            return decrypted.decode('utf-8')
        except Exception:
            return None

class PasswordManager:
    def __init__(self):
        self.passwords_file = 'passwords.txt'
        self.security = Security()
        self.old_passwords = {}

    def _get_encryption_key(self, username):
        return SimpleEncryptor._derive_key(username, "default_master_password")

    def _store_old_password(self, username, account_name, password):
        if username not in self.old_passwords:
            self.old_passwords[username] = {}
        if account_name not in self.old_passwords[username]:
            self.old_passwords[username][account_name] = PasswordStack()
        self.old_passwords[username][account_name].push(password)

    def add_password(self, username, account_category, account_username, password):
        # We now expect a 4-element tuple from get_user_passwords by default
        existing_passwords = self.get_user_passwords(username)
        for cat, user, _, _ in existing_passwords:
            if cat.lower() == account_category.lower() and user.lower() == account_username.lower():
                return False
        key = self._get_encryption_key(username)
        encrypted_password = SimpleEncryptor.encrypt(password, key)
        entry = {
            'username': username,
            'account_name': account_category,
            'account_username': account_username,
            'encrypted_password': encrypted_password,
            'category': account_category,
            'timestamp': time.time()
        }
        with open(self.passwords_file, 'a') as file:
            file.write(json.dumps(entry) + '\n')
        return True

    # ⭐ THIS IS THE CORRECTED METHOD
    def get_user_passwords(self, username, include_timestamp=False):
        passwords = []
        key = self._get_encryption_key(username)
        if not os.path.exists(self.passwords_file):
            return passwords
        with open(self.passwords_file, 'r') as file:
            for line in file:
                if line.strip():
                    try:
                        entry = json.loads(line.strip())
                        if entry['username'] == username:
                            decrypted_password = SimpleEncryptor.decrypt(
                                entry['encrypted_password'], key
                            )
                            if decrypted_password:
                                category = entry.get('category', entry['account_name'])
                                base_tuple = (
                                    entry['account_name'],
                                    entry['account_username'],
                                    decrypted_password,
                                    category
                                )
                                if include_timestamp:
                                    timestamp = entry.get('timestamp', 0)
                                    passwords.append(base_tuple + (timestamp,))
                                else:
                                    passwords.append(base_tuple)
                    except (json.JSONDecodeError, KeyError):
                        continue
        return passwords

    def update_password(self, username, account_category, account_username, new_password):
        key = self._get_encryption_key(username)
        entries = []
        updated = False
        if os.path.exists(self.passwords_file):
            with open(self.passwords_file, 'r') as file:
                for line in file:
                    if line.strip():
                        try:
                            entry = json.loads(line.strip())
                            if (entry['username'] == username and 
                                entry['account_name'] == account_category and
                                entry['account_username'] == account_username):
                                old_password = SimpleEncryptor.decrypt(entry['encrypted_password'], key)
                                if old_password:
                                    self._store_old_password(username, account_category, old_password)
                                entry['encrypted_password'] = SimpleEncryptor.encrypt(new_password, key)
                                entry['timestamp'] = time.time()
                                updated = True
                            entries.append(entry)
                        except json.JSONDecodeError:
                            continue
        if updated:
            with open(self.passwords_file, 'w') as file:
                for entry in entries:
                    file.write(json.dumps(entry) + '\n')
        return updated

    def delete_password(self, username, account_category, account_username):
        entries = []
        deleted = False
        if os.path.exists(self.passwords_file):
            with open(self.passwords_file, 'r') as file:
                for line in file:
                    if line.strip():
                        try:
                            entry = json.loads(line.strip())
                            if not (entry['username'] == username and
                                    entry['account_name'] == account_category and
                                    entry['account_username'] == account_username):
                                entries.append(entry)
                            else:
                                deleted = True
                        except json.JSONDecodeError:
                            continue
        if deleted:
            with open(self.passwords_file, 'w') as file:
                for entry in entries:
                    file.write(json.dumps(entry) + '\n')
        return deleted

    def get_old_passwords(self, username, account_category):
        if (username in self.old_passwords and
            account_category in self.old_passwords[username]):
            return self.old_passwords[username][account_category].get_all()
        return []

    def restore_old_password(self, username, account_category, account_username, index):
        old_passwords = self.get_old_passwords(username, account_category)
        if 0 <= index < len(old_passwords):
            password_to_restore = old_passwords[index]
            return self.update_password(username, account_category, account_username, password_to_restore)
        return False
