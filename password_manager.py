import json
import base64
import os
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
import getpass

class SecurePasswordManager:
    def __init__(self, vault_file="passwords.vault", key_file="key.key"):
        self.vault_file = vault_file
        self.key_file = key_file
        self.fernet = None
        
    def derive_key(self, password: str, salt: bytes) -> bytes:
        """Derive encryption key from password using PBKDF2"""
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=100000,
        )
        return base64.urlsafe_b64encode(kdf.derive(password.encode()))
    
    def initialize_vault(self, master_password):
        """Initialize new password vault"""
        salt = os.urandom(16)
        key = self.derive_key(master_password, salt)
        self.fernet = Fernet(key)
        
        # Save salt and encrypted empty vault
        vault_data = {
            "salt": base64.b64encode(salt).decode(),
            "passwords": {}
        }
        self.save_vault(vault_data)
        print("New password vault created!")
    
    def load_vault(self, master_password):
        """Load existing vault"""
        try:
            with open(self.vault_file, 'r') as f:
                vault_data = json.load(f)
            
            salt = base64.b64decode(vault_data["salt"])
            key = self.derive_key(master_password, salt)
            self.fernet = Fernet(key)
            
            # Test decryption
            if vault_data["passwords"]:
                test_encrypted = list(vault_data["passwords"].values())[0]
                self.fernet.decrypt(test_encrypted.encode())
            
            return vault_data
        except Exception as e:
            print("Invalid master password or corrupted vault")
            return None
    
    def save_vault(self, vault_data):
        """Save vault to file"""
        with open(self.vault_file, 'w') as f:
            json.dump(vault_data, f, indent=4)
    
    def add_password(self, service, username, password):
        """Add new password entry"""
        vault_data = self.load_vault(getpass.getpass("Master password: "))
        if not vault_data:
            return
        
        # Encrypt the password
        encrypted_password = self.fernet.encrypt(password.encode()).decode()
        vault_data["passwords"][service] = {
            "username": username,
            "password": encrypted_password,
            "service": service
        }
        
        self.save_vault(vault_data)
        print(f"Password for {service} added successfully!")
    
    def get_password(self, service):
        """Retrieve password for service"""
        vault_data = self.load_vault(getpass.getpass("Master password: "))
        if not vault_data or service not in vault_data["passwords"]:
            print("Service not found!")
            return
        
        entry = vault_data["passwords"][service]
        decrypted_password = self.fernet.decrypt(entry["password"].encode()).decode()
        
        print(f"\nService: {service}")
        print(f"Username: {entry['username']}")
        print(f"Password: {decrypted_password}")

if __name__ == "__main__":
    manager = SecurePasswordManager()
    
    if not os.path.exists("passwords.vault"):
        print("Creating new password vault...")
        master_pwd = getpass.getpass("Set master password: ")
        manager.initialize_vault(master_pwd)
    
    # Example usage
    manager.add_password("github", "user@example.com", "secure_password_123")
    manager.get_password("github")