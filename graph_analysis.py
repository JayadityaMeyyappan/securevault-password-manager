"""
Graph Analysis Module
"""
import json
from collections import defaultdict, deque

# ... (PasswordGraph class remains unchanged)
class PasswordGraph:
    def __init__(self): self.graph = defaultdict(list); self.password_nodes = defaultdict(list)
    def add_account(self, account, password):
        self.password_nodes[password].append(account)
        if len(self.password_nodes[password]) > 1:
            accounts_with_same_password = self.password_nodes[password]
            for i, acc1 in enumerate(accounts_with_same_password):
                for j, acc2 in enumerate(accounts_with_same_password):
                    if i != j and acc2 not in self.graph[acc1]: self.graph[acc1].append(acc2)
    def find_leak_path(self, start_node):
        if start_node not in self.graph: return [start_node]
        visited = set(); queue = deque([start_node]); visited.add(start_node); impacted_group = []
        while queue:
            current = queue.popleft()
            impacted_group.append(current)
            for neighbor in self.graph[current]:
                if neighbor not in visited: visited.add(neighbor); queue.append(neighbor)
        return impacted_group
    def display_graph(self):
        if not self.graph: print("No password reuse detected.")
        else:
            print("Password Reuse Graph (Adjacency List):")
            for account, neighbors in self.graph.items():
                if neighbors: print(f"  {account} -> {', '.join(neighbors)}")
    def get_reuse_groups(self):
        visited = set(); groups = []
        for node in self.graph:
            if node not in visited:
                group = []; queue = deque([node]); visited.add(node)
                while queue:
                    current = queue.popleft(); group.append(current)
                    for neighbor in self.graph[current]:
                        if neighbor not in visited: visited.add(neighbor); queue.append(neighbor)
                if len(group) > 1: groups.append(group)
        return groups

class GraphAnalysis:
    def __init__(self):
        self.graph_file = 'graph.txt'
        from password_manager import PasswordManager
        self.pass_manager = PasswordManager()

    # ⭐ MODIFIED to expect a 4-element tuple again
    def analyze_password_reuse(self, username):
        user_passwords = self.pass_manager.get_user_passwords(username)
        graph = PasswordGraph()
        for account_category, account_username, password, _ in user_passwords:
            unique_node_id = f"{account_category} ({account_username})"
            graph.add_account(unique_node_id, password)
        return graph
    
    def get_breach_impact(self, username, unique_node_id):
        graph = self.analyze_password_reuse(username)
        return graph.find_leak_path(unique_node_id)
        
    def display_reuse_graph(self, username):
        graph = self.analyze_password_reuse(username)
        graph.display_graph()
