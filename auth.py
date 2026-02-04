"""
Authentication Module
Handles user registration, login, and master password management
Team: Authentication
Uses built-in hashlib for security - no external dependencies
"""

import hashlib
import os
import secrets
import base64
import hmac

class Authentication:
    def __init__(self):
        """Initialize authentication system"""
        self.users_file = 'users.txt'
        
    def _hash_password(self, password, salt=None):
        """
        Hash password using PBKDF2_HMAC with hashlib (built-in)
        Time Complexity: O(iterations) - Typically O(100000)
        Space Complexity: O(1) - Fixed output size
        """
        if salt is None:
            salt = secrets.token_bytes(16)
            
        # Using PBKDF2_HMAC for secure password hashing with hashlib
        hashed = hashlib.pbkdf2_hmac(
            'sha256',
            password.encode('utf-8'),
            salt,
            100000,  # 100,000 iterations
            dklen=32  # 32 bytes output
        )
        
        return base64.b64encode(salt + hashed).decode('utf-8')
    
    def _verify_password(self, password, hashed_password):
        """
        Verify password against stored hash
        Time Complexity: O(iterations) - Same as hashing
        Space Complexity: O(1)
        """
        try:
            decoded = base64.b64decode(hashed_password.encode('utf-8'))
            salt = decoded[:16]
            stored_hash = decoded[16:]
            
            # Recompute hash with the same salt
            computed_hash = hashlib.pbkdf2_hmac(
                'sha256',
                password.encode('utf-8'),
                salt,
                100000,
                dklen=32
            )
            
            # Use hmac.compare_digest to prevent timing attacks
            return hmac.compare_digest(stored_hash, computed_hash)
            
        except Exception:
            return False
    
    def _user_exists(self, username):
        """
        Check if username already exists
        Time Complexity: O(n) - Linear scan of file
        Space Complexity: O(1)
        """
        if not os.path.exists(self.users_file):
            return False
            
        with open(self.users_file, 'r') as file:
            for line in file:
                if line.strip():
                    stored_user, _ = line.strip().split(':', 1)
                    if stored_user == username:
                        return True
        return False
    
    def register_user(self, username, password):
        """
        Register a new user
        Time Complexity: O(n) - Check existing + write
        Space Complexity: O(1)
        """
        if self._user_exists(username):
            return False
            
        hashed_password = self._hash_password(password)
        
        with open(self.users_file, 'a') as file:
            file.write(f"{username}:{hashed_password}\n")
            
        return True
    
    def login_user(self, username, password):
        """
        Authenticate user login
        Time Complexity: O(n) - Linear file scan
        Space Complexity: O(1)
        """
        if not os.path.exists(self.users_file):
            return False
            
        with open(self.users_file, 'r') as file:
            for line in file:
                if line.strip():
                    try:
                        stored_user, stored_hash = line.strip().split(':', 1)
                        if stored_user == username:
                            return self._verify_password(password, stored_hash)
                    except ValueError:
                        continue
        return False
    
    def reset_master_password(self, username, current_password, new_password):
        """
        Reset user's master password
        Time Complexity: O(n) - File read and rewrite
        Space Complexity: O(n) - Stores all users temporarily
        """
        if not self.login_user(username, current_password):
            return False
            
        # Read all users
        users = []
        with open(self.users_file, 'r') as file:
            for line in file:
                if line.strip():
                    stored_user, stored_hash = line.strip().split(':', 1)
                    users.append((stored_user, stored_hash))
        
        # Update password for the specific user
        new_hashed_password = self._hash_password(new_password)
        with open(self.users_file, 'w') as file:
            for user, pwd_hash in users:
                if user == username:
                    file.write(f"{user}:{new_hashed_password}\n")
                else:
                    file.write(f"{user}:{pwd_hash}\n")
                    
        return True
    
    def get_all_users(self):
        """
        Get list of all registered users
        Time Complexity: O(n)
        Space Complexity: O(n)
        """
        users = []
        if os.path.exists(self.users_file):
            with open(self.users_file, 'r') as file:
                for line in file:
                    if line.strip():
                        username, _ = line.strip().split(':', 1)
                        users.append(username)
        return users
