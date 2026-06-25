# SAST Tool - Static Application Security Testing

A full-stack **Static Application Security Testing (SAST)** tool that analyzes source code for security vulnerabilities, syntax errors, and code quality issues across multiple programming languages. Built with a Django REST backend and a React/Vite frontend featuring a professional IDE-like interface powered by Monaco Editor.

---

## Table of Contents

- [Features](#features)
- [Tech Stack](#tech-stack)
- [Project Structure](#project-structure)
- [Supported Languages](#supported-languages)
- [Security Rules Coverage](#security-rules-coverage)
- [API Reference](#api-reference)
- [Getting Started](#getting-started)
- [How It Works](#how-it-works)
- [Screenshots](#screenshots)

---

## Features

- **Multi-Language Code Analysis** - Supports 8+ programming languages with language-specific parsing
- **AST Generation** - Full Abstract Syntax Tree generation for analyzed code
- **60+ Security Rules** - Comprehensive vulnerability detection covering OWASP Top 10 and more
- **Syntax & Semantic Error Detection** - Language-specific error reporting
- **Monaco Code Editor** - Professional-grade code editing with syntax highlighting (VS Code's editor)
- **File Upload Support** - Upload source files directly for analysis (`.js`, `.py`, `.java`, `.cpp`, `.c`, `.ts`, `.json`, `.txt`)
- **Three Analysis Views** - Rule Engine (vulnerabilities), AST viewer, and Error report
- **Real-time Feedback** - Loading indicators and on-demand analysis
- **Dark-Themed IDE** - Modern developer-friendly interface

---

## Tech Stack

### Backend
| Technology | Purpose |
|---|---|
| **Django 5.2** | Web framework & REST API |
| **Django REST Framework** | API serialization & decorators |
| **Python AST** | Python code parsing |
| **ANTLR4** | Java grammar-based parsing |
| **Esprima** (Node.js) | JavaScript/ECMAScript parsing |
| **MongoDB** | Document storage for analysis records |
| **SQLite3** | Default Django database |

### Frontend
| Technology | Purpose |
|---|---|
| **React 19** | Component-based UI |
| **Vite 6** | Build tool & dev server |
| **Monaco Editor** | Professional code editor (@monaco-editor/react) |
| **Axios** | HTTP client for API communication |
| **CSS Flexbox** | Responsive layout |

---

## Project Structure

```
HTS/
├── backend_ide/                    # Django Backend
│   ├── manage.py                   # Django CLI utility
│   ├── db.sqlite3                  # SQLite database
│   ├── backend_ide/                # Django project config
│   │   ├── settings.py             # Settings (CORS, apps, DB)
│   │   ├── urls.py                 # URL routing
│   │   ├── wsgi.py
│   │   └── asgi.py
│   ├── analyzer/                   # Core analysis app
│   │   ├── views.py                # API endpoint (analyze_code_view)
│   │   ├── parser.py               # Language detection & code parsing
│   │   ├── rules.py                # 60+ security rules database
│   │   ├── models.py               # Django models
│   │   ├── serializers.py          # DRF serializers
│   │   └── antlr_java/             # ANTLR4 Java parser
│   │       ├── antlr-4.13.1-complete.jar
│   │       └── generated/          # Generated lexer/parser
│   └── js_parser/                  # Node.js JavaScript parser
│       ├── parse_js.js             # Esprima-based JS parser
│       └── package.json
│
├── frontend-ide/                   # React Frontend
│   ├── index.html                  # Entry HTML
│   ├── vite.config.js              # Vite configuration
│   ├── package.json                # Dependencies
│   └── src/
│       ├── main.jsx                # React entry point
│       ├── App.jsx                 # Main app (two-panel layout)
│       ├── App.css                 # Layout styles
│       ├── index.css               # Global styles
│       └── components/
│           ├── IDEBox.jsx          # Code editor component
│           ├── IDEBox.css          # Editor styles
│           ├── PANEL.jsx           # Analysis output panel
│           └── PANEL.css           # Panel styles
│
└── README.md
```

---

## Supported Languages

| Language | AST Parsing | Security Rules | Parser Technology |
|---|---|---|---|
| **Python** | Yes | Yes | Python `ast` module |
| **JavaScript** | Yes | Yes | Esprima (Node.js subprocess) |
| **Java** | Yes | Yes | ANTLR4 grammar-based parser |
| **C/C++** | No | Yes | Regex-based rule matching |
| **PHP** | Partial | Yes | PHP subprocess parser |
| **Go** | No | Yes | Regex-based rule matching |
| **Ruby** | No | Yes | Regex-based rule matching |
| **Rust** | No | Yes | Regex-based rule matching |
| **Swift** | No | Yes | Regex-based rule matching |
| **SQL** | No | Yes | Regex-based rule matching |

Language detection is automatic using keyword-based pattern matching with weighted scoring.

---

## Security Rules Coverage

### By Vulnerability Category

| Category | Description | Languages |
|---|---|---|
| **Code Injection** | `eval()`, `exec()`, dynamic code execution | Python, JS, PHP, Ruby |
| **Command Injection** | `system()`, `shell_exec()`, `subprocess` with `shell=True` | Python, Java, C/C++, PHP, Ruby, Go |
| **SQL Injection** | String concatenation in queries, tautology attacks | Python, Java, PHP, Ruby, Go, Swift, SQL |
| **XSS** | `innerHTML`, `document.write()`, `dangerouslySetInnerHTML` | JavaScript |
| **Buffer Overflow** | `gets()`, `strcpy()`, `sprintf()`, unbounded `scanf` | C/C++ |
| **Weak Cryptography** | MD5, SHA-1, DES, ECB mode usage | Java, PHP, Go, Swift |
| **Insecure Deserialization** | `pickle.load()`, `ObjectInputStream`, `Marshal.load()` | Python, Java, Ruby |
| **XXE** | XML External Entity injection | Java |
| **Hardcoded Secrets** | Passwords, API keys, tokens embedded in code | All languages |
| **Secret Patterns** | AWS keys, GitHub tokens, Slack tokens, Google API keys, private keys | General (all languages) |
| **SSL/TLS Issues** | `verify=False`, certificate validation bypass | Python |
| **Unsafe Functions** | Race conditions (`mktemp`), force unwrapping (Swift) | Python, Swift |

### Rule Count by Language

- **Python:** 9 rules
- **JavaScript:** 7 rules
- **Java:** 8 rules
- **C/C++:** 8 rules
- **PHP:** 7 rules
- **Ruby:** 4 rules
- **Go:** 4 rules
- **Swift:** 4 rules
- **SQL:** 2 rules
- **General (cross-language):** 9 rules
- **Total: 60+ security rules**

---

## API Reference

### Analyze Code

```
POST /api/analyze/
```

**Request Body:**
```json
{
  "code": "def hello():\n    print('Hello World')"
}
```

**Response:**
```json
{
  "message": "Code analyzed and saved",
  "language": "Python",
  "result": {
    "ast": {
      "type": "Module",
      "body": [ ... ]
    },
    "errors": [],
    "rules": [
      "Matched rule: Use of eval() detected"
    ],
    "vulnerabilities": [
      {
        "line": 5,
        "detail": "eval() can execute arbitrary code...",
        "rule_id": "Use of eval()"
      }
    ]
  }
}
```

**Alternate endpoint:** `POST /analyze/`

---

## Getting Started

### Prerequisites

- Python 3.10+
- Node.js 18+
- MongoDB (running instance)
- PHP (optional, for PHP parsing)

### Backend Setup

```bash
# Navigate to backend
cd backend_ide

# Create and activate virtual environment
python -m venv .venv
source .venv/bin/activate        # Linux/Mac
# .venv\Scripts\activate         # Windows

# Install Python dependencies
pip install django djangorestframework django-cors-headers pymongo antlr4-python3-runtime

# Install JS parser dependencies
cd js_parser
npm install
cd ..

# Run database migrations
python manage.py migrate

# Start the backend server
python manage.py runserver
```

The backend API will be available at `http://localhost:8000`.

### Frontend Setup

```bash
# Navigate to frontend
cd frontend-ide

# Install dependencies
npm install

# Start the development server
npm run dev
```

The frontend will be available at `http://localhost:5173`.

### MongoDB

Ensure MongoDB is running locally on the default port (`27017`). The backend connects to MongoDB to store analysis records.

---

## How It Works

### Architecture Diagram

```
┌──────────────────────────────────────────────────────┐
│                    Frontend (React + Vite)            │
│                                                      │
│  ┌─────────────────┐     ┌────────────────────────┐  │
│  │   Monaco Editor  │     │    Analysis Panel      │  │
│  │   (IDEBox.jsx)   │     │    (PANEL.jsx)         │  │
│  │                  │     │                        │  │
│  │  - Write code    │     │  - Rule Engine view    │  │
│  │  - Upload files  │     │  - AST viewer          │  │
│  │  - Copy code     │     │  - Error report        │  │
│  └─────────────────┘     └───────────┬────────────┘  │
│                                      │               │
└──────────────────────────────────────┼───────────────┘
                                       │ POST /analyze/
                                       ▼
┌──────────────────────────────────────────────────────┐
│                 Backend (Django REST)                 │
│                                                      │
│  ┌──────────────┐  ┌────────────┐  ┌──────────────┐  │
│  │   Language    │  │   Code     │  │   Security   │  │
│  │   Detection   │→│   Parser   │→│   Rules      │  │
│  │              │  │            │  │   Engine     │  │
│  │  Regex-based │  │  AST gen   │  │  60+ rules   │  │
│  │  weighted    │  │  per lang  │  │  per lang    │  │
│  └──────────────┘  └────────────┘  └──────────────┘  │
│                                                      │
│  Parsers: Python AST │ ANTLR4 (Java) │ Esprima (JS) │
└──────────────────────────────┬───────────────────────┘
                               │
                               ▼
                     ┌──────────────────┐
                     │     MongoDB      │
                     │  Analysis Store  │
                     └──────────────────┘
```

### Analysis Pipeline

1. **User writes or uploads code** in the Monaco Editor
2. **User clicks an action button** (Rule Engine, AST, or Errors)
3. **Frontend sends POST request** with the code to the Django backend
4. **Backend detects the language** using regex pattern matching with weighted scoring
5. **Code is parsed** using the appropriate language-specific parser (Python AST, ANTLR4 for Java, Esprima for JS)
6. **Security rules are applied** - regex patterns matched line-by-line against 60+ rules
7. **Results are stored** in MongoDB for record-keeping
8. **Structured JSON response** is returned to the frontend
9. **Frontend renders the results** in the output panel (vulnerabilities with line numbers, AST tree, or error list)

---

## Screenshots

*The application features a split-pane layout with a dark-themed Monaco code editor on the left (~80% width) and a white analysis output panel on the right (~20% width).*

- **Left Panel:** Code editor with file upload, copy, and run buttons
- **Right Panel:** Three action buttons (Rule Engine, AST, Errors) with formatted output display

---

## License

This project was developed as an internship project.
