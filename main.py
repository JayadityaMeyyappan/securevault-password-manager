"""
SecureVault: A DSA-Based Password Manager
Main Application Entry Point
"""
import os
import sys
import time

try:
    from auth import Authentication
    from password_manager import PasswordManager
    from security import Security
    from graph_analysis import GraphAnalysis
except ImportError as e:
    print(f"Import error: {e}"); sys.exit(1)

class SecureVault:
    def __init__(self):
        self.auth = Authentication()
        self.pass_manager = PasswordManager()
        self.security = Security()
        self.graph_analysis = GraphAnalysis()
        self.current_user = None
    
    def clear_screen(self):
        os.system('cls' if os.name == 'nt' else 'clear')
        
    def display_menu(self):
        print("\n" + "="*50)
        print("             SECUREVAULT PASSWORD MANAGER")
        print("="*50)
        if not self.current_user:
            print("1. Register")
            print("2. Login")
            print("3. Exit")
        else:
            print(f"Welcome, {self.current_user}!")
            print("1. Add Account Password")
            print("2. View All Passwords")
            print("3. Update Account Password")
            print("4. Delete Account Password")
            print("5. Check Password Strength")
            print("6. View Top Strong Passwords")
            print("7. View Password Reuse Graph")
            print("8. Generate Secure Password")
            print("9. View Passwords by Category")
            print("10. Analyze Breach Impact")
            print("11. Reset Master Password")
            print("12. Restore Old Password")
            print("13. View Security Waterfall")
            print("14. Logout")
            print("15. Exit")
        print("="*50)

    def run(self):
        while True:
            self.clear_screen()
            self.display_menu()
            try:
                choice = input("Enter your choice: ").strip()
                if not self.current_user:
                    if choice == '1': self.register_user()
                    elif choice == '2': self.login_user()
                    elif choice == '3': 
                        print("Thank you!")
                        break
                else:
                    menu_options = {
                        '1': self.add_account_password, '2': self.view_passwords,
                        '3': self.update_account_password, '4': self.delete_account_password,
                        '5': self.check_password_strength, '6': self.view_strong_passwords,
                        '7': self.view_reuse_graph, '8': self.generate_secure_password,
                        '9': self.view_by_category, '10': self.analyze_breach_impact,
                        '11': self.reset_master_password, '12': self.restore_old_password,
                        '13': self.display_security_waterfall,
                        '14': self.logout
                    }
                    if choice in menu_options: 
                        menu_options[choice]()
                    elif choice == '15': 
                        print("Thank you!")
                        break
                    else: 
                        print("Invalid choice.")
                        input("Press Enter...")
            except KeyboardInterrupt: 
                print("\n\nOperation cancelled.")
                break
            except Exception as e: 
                print(f"An error occurred: {e}")
                input("Press Enter...")

    def _select_specific_account(self, account_category):
        all_passwords = self.pass_manager.get_user_passwords(self.current_user)
        matching_accounts = [p for p in all_passwords if p[0].lower() == account_category.lower()]
        if not matching_accounts:
            print(f"No accounts found for category '{account_category}'.")
            return None
        if len(matching_accounts) == 1: 
            return matching_accounts[0]
        print(f"Multiple accounts for '{account_category}'. Please choose one:")
        for i, (_, acc_username, _, _) in enumerate(matching_accounts, 1):
            print(f"{i}. {acc_username}")
        try:
            choice = int(input("Enter your choice: "))
            if 1 <= choice <= len(matching_accounts): 
                return matching_accounts[choice - 1]
            else: 
                print("Invalid choice.")
                return None
        except ValueError: 
            print("Invalid input.")
            return None

    def display_security_waterfall(self):
        # ⭐ MODIFIED to remove symbols
        print("\n--- Security Waterfall ---")
        print("Analyzing your vault for the most critical risks...")
        report = self.security.get_password_risk_report(self.current_user)
        if not report:
            print("\nExcellent! No significant risks were found in your vault.")
        else:
            print("\nRecommendation: Update these passwords, starting from the top.\n")
            print("~" * 60)
            for score, account_id, reasons in report:
                if score >= 70: 
                    level = "CRITICAL"
                elif score >= 40: 
                    level = "HIGH RISK"
                elif score >= 20: 
                    level = "MEDIUM RISK"
                else: 
                    level = "LOW RISK"
                print(f"{level:<15} | {account_id}")
                print(f"{'':<15} | Reasons: {', '.join(reasons)}\n")
            print("~" * 60)
        input("Press Enter...")

    def register_user(self):
        print("\n--- User Registration ---")
        username = input("Enter username: ").strip()
        password = input("Enter master password: ").strip()
        if self.auth.register_user(username, password): 
            print("Registration successful!")
        else: 
            print("Registration failed. Username may already exist.")
        input("Press Enter to continue...")

    def login_user(self):
        print("\n--- User Login ---")
        username = input("Enter username: ").strip()
        password = input("Enter master password: ").strip()
        if self.auth.login_user(username, password):
            self.current_user = username
            print("Login successful!")
        else: 
            print("Login failed. Invalid credentials.")
        input("Press Enter to continue...")

    def add_account_password(self):
        print("\n--- Add Account Password ---")
        account_category = input("Enter Account Category: ").strip()
        account_username = input("Enter Account Username: ").strip()
        password = input("Enter Account Password: ").strip()
        if self.pass_manager.add_password(self.current_user, account_category, account_username, password):
            print("Password added successfully!")
        else: 
            print("Failed to add password. Entry already exists.")
        input("Press Enter...")

    def view_passwords(self):
        print("\n--- Your Saved Passwords ---")
        passwords = self.pass_manager.get_user_passwords(self.current_user)
        if not passwords: 
            print("No passwords saved yet.")
        else:
            for i, (cat, user, pwd, _) in enumerate(passwords, 1):
                print(f"{i}. Category: {cat}, Username: {user}, Password: {pwd}")
        input("Press Enter...")

    def update_account_password(self):
        print("\n--- Update Account Password ---")
        account_category = input("Enter Account Category to update: ").strip()
        selected_account = self._select_specific_account(account_category)
        if selected_account:
            _, acc_username, _, _ = selected_account
            new_password = input(f"Enter new password for {acc_username}: ").strip()
            if self.pass_manager.update_password(self.current_user, account_category, acc_username, new_password):
                print("Password updated successfully!")
            else: 
                print("Failed to update password.")
        input("Press Enter...")

    def delete_account_password(self):
        print("\n--- Delete Account Password ---")
        account_category = input("Enter Account Category to delete from: ").strip()
        selected_account = self._select_specific_account(account_category)
        if selected_account:
            _, acc_username, _, _ = selected_account
            confirm = input(f"Delete password for {acc_username}? (y/n): ").lower()
            if confirm == 'y':
                if self.pass_manager.delete_password(self.current_user, account_category, acc_username):
                    print("Password deleted successfully!")
                else: 
                    print("Failed to delete password.")
            else: 
                print("Deletion cancelled.")
        input("Press Enter...")
    
    def generate_secure_password(self):
        print("\n--- Secure Password Generator ---")
        try:
            length = int(input("Enter password length (e.g., 16): ").strip())
            num_uppercase = int(input("How many uppercase letters? (e.g., 2): ").strip())
            num_symbols = int(input("How many special symbols? (e.g., 2): ").strip())
            password = self.security.generate_secure_password(length, num_uppercase, num_symbols)
            print(f"\nGenerated Secure Password: {password}")
        except ValueError as e: 
            print(f"Error: {e}. Please check inputs.")
        except Exception: 
            print("Invalid input. Please enter numbers.")
        input("Press Enter...")
    
    def analyze_breach_impact(self):
        print("\n--- Analyze Breach Impact ---")
        account_category = input("Enter Account Category to analyze: ").strip()
        selected_account = self._select_specific_account(account_category)
        if selected_account:
            cat, user, _, _ = selected_account
            unique_node_id = f"{cat} ({user})"
            impact_group = self.graph_analysis.get_breach_impact(self.current_user, unique_node_id)
            if len(impact_group) <= 1:
                print(f"\nGood news! No other accounts are linked to '{unique_node_id}'.")
            else:
                print(f"\n!!! WARNING !!!\nA breach of '{unique_node_id}' would expose:")
                print(", ".join(impact_group))
        input("Press Enter...")
        
    def restore_old_password(self):
        print("\n--- Restore Old Password ---")
        account_category = input("Enter Account Category to restore: ").strip()
        selected_account = self._select_specific_account(account_category)
        if selected_account:
            cat, user, _, _ = selected_account
            old_passwords = self.pass_manager.get_old_passwords(self.current_user, cat)
            if not old_passwords:
                print("No old passwords found for this category.")
            else:
                print("Old passwords (most recent first):")
                for i, password in enumerate(reversed(old_passwords), 1):
                    print(f"{i}. {password}")
                try:
                    choice = int(input("Enter number to restore (0 to cancel): "))
                    if 1 <= choice <= len(old_passwords):
                        password_to_restore_index = len(old_passwords) - choice
                        if self.pass_manager.restore_old_password(self.current_user, cat, user, password_to_restore_index):
                            print("Password restored successfully!")
                        else: 
                            print("Failed to restore password.")
                except ValueError: 
                    print("Invalid input.")
        input("Press Enter...")

    def check_password_strength(self):
        print("\n--- Password Strength Check ---")
        password = input("Enter password to check: ").strip()
        is_weak = self.security.is_weak_password(password)
        entropy = self.security.calculate_entropy(password)
        print(f"Password: {password}\nWeak password: {is_weak}\nEntropy: {entropy:.2f} bits")
        input("Press Enter...")

    def view_strong_passwords(self):
        print("\n--- Top Strong Passwords ---")
        strong_passwords = self.security.get_top_strong_passwords(self.current_user, top_n=5)
        if not strong_passwords: 
            print("No passwords to display.")
        else:
            for i, (entropy, password, account) in enumerate(strong_passwords, 1):
                print(f"{i}. Account: {account}, Password: {password}, Entropy: {entropy:.2f}")
        input("Press Enter...")

    def view_reuse_graph(self):
        print("\n--- Password Reuse Analysis ---")
        self.graph_analysis.display_reuse_graph(self.current_user)
        input("Press Enter...")
        
    def view_by_category(self):
        print("\n--- View by Category ---")
        category_query = input("Enter category to view: ").strip()
        all_passwords = self.pass_manager.get_user_passwords(self.current_user)
        filtered_passwords = [p for p in all_passwords if p[0].lower() == category_query.lower()]
        if not filtered_passwords: 
            print(f"No passwords found in category '{category_query}'.")
        else:
            print(f"\n--- Passwords in Category: {category_query} ---")
            for i, (account, acc_username, password, _) in enumerate(filtered_passwords, 1):
                print(f"{i}. Category: {account}, Username: {acc_username}, Password: {password}")
        input("Press Enter...")

    def reset_master_password(self):
        print("\n--- Reset Master Password ---")
        current_password = input("Enter current master password: ").strip()
        new_password = input("Enter new master password: ").strip()
        if self.auth.reset_master_password(self.current_user, current_password, new_password):
            print("Master password reset successfully!")
        else: 
            print("Failed to reset. Current password may be incorrect.")
        input("Press Enter...")

    def logout(self):
        self.current_user = None
        print("Logged out successfully!")
        input("Press Enter...")

if __name__ == "__main__":
    app = SecureVault()
    app.run()
