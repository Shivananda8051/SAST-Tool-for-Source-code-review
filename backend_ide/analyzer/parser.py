import ast
import json
import re
import subprocess
from analyzer.rules import run_rules


def detect_language(code):
    code_lower = code.lower()
    language_patterns = {
        'Python': [
            (r'\bdef\b', 3), (r'\bimport\b', 2), (r'\bprint\(', 2),
            (r'\bself\b', 2), (r'\bnone\b', 1), (r'\btrue\b', 1), (r'\bfalse\b', 1),
            (r'\belif\b', 2), (r'\bexcept\b', 2), (r'\btry:', 1),
            (r'\bclass\b', 2), (r'\blambda\b', 2), (r'\byield\b', 1),
            (r'\bglobal\b', 1), (r'\blist\(', 1), (r'\bdict\(', 1), (r'\bset\(', 1)
        ],
        'C/C++': [
            (r'#include', 3), (r'int\s+main', 3), (r'cout\s*<<', 2),
            (r'cin\s*>>', 2), (r'std::', 2), (r'->', 1), (r'::', 1),
            (r'printf\(', 2), (r'scanf\(', 2), (r'malloc\(', 2),
            (r'free\(', 2), (r'sizeof\(', 1)
        ],
        'Java': [
            (r'public\s+static\s+void\s+main', 3), (r'System\.out\.println', 3),
            (r'import\s+java\.', 2), (r'class\s+\w+', 2), (r'new\s+\w+', 2),
            (r'implements', 1), (r'extends', 1), (r'throws', 1),
            (r'try\s*{', 1), (r'catch\s*\(', 1), (r'final\s+', 1),
            (r'private\s+', 1), (r'public\s+', 1), (r'protected\s+', 1)
        ],
        'JavaScript': [
            (r'function\b', 3), (r'console\.log', 3), (r'\blet\b', 2),
            (r'\bconst\b', 2), (r'\bvar\b', 2), (r'=>', 2),
            (r'document\.getElementById', 1), (r'window\.', 1),
            (r'alert\(', 1), (r'JSON\.stringify\(', 1), (r'async\b', 1),
            (r'await\b', 1)
        ],
        'Go': [
            (r'package\s+main', 3), (r'func\s+main\s*\(\)', 3), (r'fmt\.Println', 2),
            (r'import\s+"', 2), (r'go\s+func', 1), (r'make\(', 2),
            (r'chan\s+', 1), (r':=', 2), (r'defer\s+', 1)
        ],
        'Rust': [
            (r'fn\s+main\s*\(\)', 3), (r'let\s+mut\s+', 2), (r'println!', 2),
            (r'use\s+std::', 2), (r'match\s+', 2), (r'impl\s+', 1),
            (r'enum\s+', 1), (r'struct\s+', 1), (r'Result<', 1),
            (r'Ok\(', 1), (r'Err\(', 1)
        ],
        'PHP': [
            (r'<\?php', 5), (r'echo\s', 2), (r'\$_', 3), (r'->', 2),
            (r'::', 2), (r'function\s', 2), (r'array\(', 2),
            (r'mysqli_', 2), (r'PDO', 2), (r'public\s+function', 2)
        ],
        'Ruby': [
            (r'\bdef\b', 3), (r'\bend\b', 3), (r'\bputs\b', 2),
            (r'\bclass\b', 2), (r'\bmodule\b', 2), (r'@', 1),
            (r'\bbegin\b', 1), (r'\brescue\b', 1),
            (r'\bunless\b', 1), (r'\belsif\b', 1)
        ]
    }

    scores = {lang: 0 for lang in language_patterns}

    for lang, patterns in language_patterns.items():
        for pattern, weight in patterns:
            if re.search(pattern, code_lower):
                scores[lang] += weight

    best_lang = max(scores, key=scores.get)
    return best_lang if scores[best_lang] > 0 else 'Unknown'

def ast_to_dict(node):
    if isinstance(node, ast.AST):
        result = {'_type': type(node).__name__}
        for field in node._fields:
            result[field] = ast_to_dict(getattr(node, field))
        return result
    elif isinstance(node, list):
        return [ast_to_dict(item) for item in node]
    else:
        return node

def parse_python(code):
    try:
        tree = ast.parse(code)
        ast_json = ast_to_dict(tree)
        rules, vulns = run_rules(code, "Python")
        return {
            "ast": ast_json,
            "errors": [],
            "rules": rules,
            "vulnerabilities": vulns
        }
    except SyntaxError as e:
        return {
            "ast": {},
            "errors": [str(e)],
            "rules": [],
            "vulnerabilities": []
        }

def parse_javascript(code):
    script_path = r"C:\Users\HP\Desktop\backend_ide\js_parser\parse_js.js"
    try:
        process = subprocess.Popen(
            ['node', script_path],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True
        )
        stdout, stderr = process.communicate(code)
        if process.returncode != 0:
            return {
                "ast": {},
                "errors": [stderr.strip()],
                "rules": [],
                "vulnerabilities": []
            }

        ast_result = json.loads(stdout)
        rules, vulns = run_rules(code, "JavaScript")

        return {
            "ast": ast_result,
            "errors": [],
            "rules": rules,
            "vulnerabilities": vulns
        }
    except Exception as e:
        return {
            "ast": {},
            "errors": [str(e)],
            "rules": [],
            "vulnerabilities": []
        }

def parse_cpp(code):
    rules, vulns = run_rules(code, "C/C++")
    return {
        "ast": {},  # Placeholder
        "errors": [],
        "rules": rules,
        "vulnerabilities": vulns
    }

from antlr4 import *
from analyzer.antlr_java.generated.JavaLexer import JavaLexer
from analyzer.antlr_java.generated.JavaParser import JavaParser


def build_ast(node):
    if node is None:
        return None
    result = {
        "type": type(node).__name__,
        "text": node.getText() if hasattr(node, 'getText') else "",
        "children": []
    }
    for i in range(node.getChildCount()):
        child = node.getChild(i)
        result["children"].append(build_ast(child))
    return result


def parse_java(code):
    try:
        input_stream = InputStream(code)
        lexer = JavaLexer(input_stream)
        stream = CommonTokenStream(lexer)
        parser = JavaParser(stream)
        tree = parser.compilationUnit()

        ast_json = build_ast(tree)

        rules, vulns = run_rules(code, "Java")

        return {
            "ast": ast_json,
            "errors": [],
            "rules": rules,
            "vulnerabilities": vulns
        }
    except Exception as e:
        return {
            "ast": {},
            "errors": [str(e)],
            "rules": [],
            "vulnerabilities": []
        }

def parse_php(code):
    script_path = r"C:\Users\HP\Desktop\backend_ide\php_parser\parse_php.php"
    try:
        process = subprocess.Popen(
            ['php', script_path],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True
        )
        stdout, stderr = process.communicate(code)

        if process.returncode != 0 or 'error' in stdout:
            return {
                "ast": {},
                "errors": [stderr.strip() or stdout.strip()],
                "rules": [],
                "vulnerabilities": []
            }

        ast_result = json.loads(stdout)
        rules, vulns = run_rules(code, "PHP")
        return {
            "ast": ast_result,
            "errors": [],
            "rules": rules,
            "vulnerabilities": vulns
        }
    except Exception as e:
        return {
            "ast": {},
            "errors": [str(e)],
            "rules": [],
            "vulnerabilities": []
        }


def parse_code(code, language):
    if language == 'Python':
        return parse_python(code)
    elif language == 'JavaScript':
        return parse_javascript(code)
    elif language == 'PHP':
        return parse_php(code)
    elif language == 'C/C++':
        return parse_cpp(code)
    elif language == 'Java':
        return parse_java(code)
    else:
        return {
            "ast": {},
            "errors": ["Unsupported language"],
            "rules": [],
            "vulnerabilities": []
        }
