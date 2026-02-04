"""
Security Module
"""
import math
import heapq
import string
import secrets
import time
from collections import defaultdict

# ... (TrieNode, PasswordTrie, PasswordHeap classes remain unchanged)
class TrieNode:
    def __init__(self): self.children = {}; self.is_end = False
class PasswordTrie:
    def __init__(self):
        self.root = TrieNode(); self.common_passwords = ["password", "123456", "admin", "qwerty"]
        self._build_common_passwords()
    def _build_common_passwords(self):
        for password in self.common_passwords: self.insert(password.lower())
    def insert(self, word):
        node = self.root
        for char in word:
            if char not in node.children: node.children[char] = TrieNode()
            node = node.children[char]
        node.is_end = True
    def search_prefix(self, word):
        node = self.root
        for char in word.lower():
            if char not in node.children: return False
            node = node.children[char]
            if node.is_end: return True
        return False
class PasswordHeap:
    def __init__(self): self.heap = []
    def push(self, entropy, password, account): heapq.heappush(self.heap, (-entropy, password, account))
    def get_top_n(self, n):
        sorted_heap = sorted(self.heap, key=lambda x: x[0])
        result = []
        for neg_entropy, password, account in sorted_heap[:n]:
            result.append((-neg_entropy, password, account))
        return result

class Security:
    def __init__(self):
        self.trie = TrieNode(); self.heap = PasswordHeap()

    def calculate_entropy(self, password):
        # ... (unchanged)
        if not password: return 0
        char_set = 0
        if any(c in string.ascii_lowercase for c in password): char_set += 26
        if any(c in string.ascii_uppercase for c in password): char_set += 26
        if any(c in string.digits for c in password): char_set += 10
        if any(c in string.punctuation for c in password): char_set += 32
        if char_set == 0: char_set = 1
        return len(password) * math.log2(char_set)

    def is_weak_password(self, password):
        # ... (unchanged)
        # This will need self.trie to be an instance of PasswordTrie
        # Small fix from previous code
        if not hasattr(self, 'password_trie_instance'):
             self.password_trie_instance = PasswordTrie()
        if self.password_trie_instance.search_prefix(password): return True
        if len(password) < 8: return True
        return self.calculate_entropy(password) < 40

    # ⭐ MODIFIED to expect a 4-element tuple
    def get_top_strong_passwords(self, username, top_n=5):
        from password_manager import PasswordManager
        pass_manager = PasswordManager()
        # This now gets the default 4-element tuple, fixing the error
        user_passwords = pass_manager.get_user_passwords(username)
        self.heap = PasswordHeap()
        for cat, user, pwd, _ in user_passwords:
            entropy = self.calculate_entropy(pwd)
            unique_id = f"{cat} ({user})"
            self.heap.push(entropy, pwd, unique_id)
        return self.heap.get_top_n(top_n)

    def generate_secure_password(self, length, num_uppercase, num_symbols):
        # ... (unchanged)
        if num_uppercase + num_symbols > length:
            raise ValueError("Sum of character counts exceeds total length.")
        uppercase_chars = [secrets.choice(string.ascii_uppercase) for _ in range(num_uppercase)]
        symbol_chars = [secrets.choice(string.punctuation) for _ in range(num_symbols)]
        remaining_length = length - num_uppercase - num_symbols
        other_chars_pool = string.ascii_lowercase + string.digits
        other_chars = [secrets.choice(other_chars_pool) for _ in range(remaining_length)]
        password_chars = uppercase_chars + symbol_chars + other_chars
        secrets.SystemRandom().shuffle(password_chars)
        return "".join(password_chars)

    # ⭐ MODIFIED to specifically request the timestamp
    def get_password_risk_report(self, username):
        from password_manager import PasswordManager
        from graph_analysis import GraphAnalysis
        pass_manager = PasswordManager()
        graph_analysis = GraphAnalysis()

        # This is the ONLY place that requests the 5-element tuple
        user_passwords = pass_manager.get_user_passwords(username, include_timestamp=True)
        reuse_graph = graph_analysis.analyze_password_reuse(username)
        
        risk_heap = []
        for cat, user, pwd, _, ts in user_passwords:
            risk_score = 0; reasons = []
            if self.is_weak_password(pwd):
                risk_score += 50; reasons.append("Weak Password")
            unique_id = f"{cat} ({user})"
            for group in reuse_graph.get_reuse_groups():
                if unique_id in group:
                    risk_score += 20 * (len(group) - 1)
                    reasons.append(f"Reused across {len(group)} accounts"); break
            if ts > 0:
                age_days = int((time.time() - ts) / (24 * 3600))
                if age_days > 365:
                    risk_score += 15; reasons.append("Over 1 year old")
                elif age_days > 90:
                    risk_score += 5; reasons.append("Over 90 days old")
            if risk_score > 0:
                heapq.heappush(risk_heap, (-risk_score, unique_id, reasons))

        sorted_risk_report = []
        while risk_heap:
            neg_score, unique_id, reasons = heapq.heappop(risk_heap)
            sorted_risk_report.append((-neg_score, unique_id, reasons))
        return sorted_risk_report
