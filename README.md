# SecureVault – Password Manager (Python)

SecureVault is a console-based password manager application developed using Python.  
The project focuses on applying core concepts of Data Structures & Algorithms (DSA) and basic cybersecurity principles to build a secure and modular password management system.

The application allows users to register and log in using a master password, securely store multiple account passwords, analyze password strength, detect password reuse using graph-based analysis, and assess the potential impact of a security breach.

---

## 🚀 Features

- User registration and login with securely hashed master passwords  
- Encrypted storage of account passwords  
- Add, update, delete, and restore old passwords  
- Password strength checking using entropy calculation  
- Detection of weak and commonly used passwords  
- Password reuse detection using graph traversal  
- Breach impact analysis to identify linked compromised accounts  
- Secure random password generator  
- Categorized storage of account credentials  

---

## 🧠 Concepts & Technologies Used

- **Programming Language:** Python  
- **Security:**  
  - Hashing using `hashlib`  
  - Basic encryption using XOR-based encryption and Base64 encoding  
- **Data Structures & Algorithms:**  
  - Stack (to manage old passwords)  
  - Heap (to rank strong passwords)  
  - Trie (to detect common/weak passwords)  
  - Graph & BFS (to detect password reuse and breach impact)  
- **Design Principles:**  
  - Modular programming  
  - Separation of concerns  
  - File-based persistent storage  

---

## 🗂️ Project Structure

```text
securevault-password-manager/
│
├── main.py              # Main application and menu-driven interface
├── auth.py              # User authentication and master password management
├── password_manager.py # Encrypted password storage and management
├── security.py          # Password strength, entropy, and password generator
├── graph_analysis.py   # Password reuse detection using graphs
└── README.md            # Project documentation
