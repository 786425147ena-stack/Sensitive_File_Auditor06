'''Rule-based sensitive-data scanner for readable text and source files.'''
import re
import ipaddress
from pathlib import Path

SUPPORTED_EXTENSIONS={".py",".txt",".json",".env",".yaml",".yml",".ini",".cfg",".conf",".xml",".csv",".js",".ts",".jsx",".tsx",".html",".htm",".sql",".properties",".md",".sh",".bat",".php",".java",".c",".cpp",".cs",".go",".rb",".log"}
PATTERNS=[
 ("Hardcoded Password",re.compile(r'''(?i)\b(?:password|passwd|pwd)\b\s*[:=]\s*["']([^"'\r\n]{3,})["']'''),"High"),
 ("API Key",re.compile(r'''(?i)\b(?:api[_-]?key|apikey)\b\s*[:=]\s*["']([^"'\r\n]{6,})["']'''),"High"),
 ("Access Token",re.compile(r'''(?i)\b(?:access[_-]?token|auth[_-]?token|token)\b\s*[:=]\s*["']([^"'\r\n]{8,})["']'''),"High"),
 ("Secret Key",re.compile(r'''(?i)\b(?:secret[_-]?key|client[_-]?secret)\b\s*[:=]\s*["']([^"'\r\n]{6,})["']'''),"High"),
 ("Private Key Header",re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),"High"),
 ("Email Address",re.compile(r"(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b"),"Low"),
 ("Jordanian Phone Number",re.compile(r"(?<!\d)(?:\+962|00962|0)7[789]\d{7}(?!\d)"),"Medium"),
 ("Possible Credit Card Number",re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)"),"High"),
 ("IPv4 Address",re.compile(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])"),"Low"),
]

def luhn_valid(value):
    digits=[int(c) for c in re.sub(r"\D","",value)]
    if not 13 <= len(digits) <= 19: return False
    total=0; parity=len(digits)%2
    for i,d in enumerate(digits):
        if i%2==parity:
            d*=2
            if d>9:d-=9
        total+=d
    return total%10==0

def valid(kind,value):
    if kind=="Possible Credit Card Number": return luhn_valid(value)
    if kind=="IPv4 Address":
        try: ipaddress.IPv4Address(value); return True
        except ValueError: return False
    return True

def scan_text(file_name,text):
    findings=[]
    for line_no,line in enumerate(text.splitlines(),1):
        seen=set()
        for kind,pattern,severity in PATTERNS:
            for match in pattern.finditer(line):
                value=(match.group(1) if match.lastindex else match.group(0)).strip()
                if not value or not valid(kind,value) or (kind,value) in seen: continue
                seen.add((kind,value))
                findings.append({"file":file_name,"line":line_no,"type":kind,"severity":severity,"value":value,"context":line.strip()[:240]})
    return findings

def scan_file(file_path):
    path=Path(file_path)
    try: text=path.read_text(encoding="utf-8-sig")
    except UnicodeDecodeError:
        try: text=path.read_text(encoding="latin-1")
        except (OSError,UnicodeError): return []
    except OSError: return []
    return scan_text(path.name,text)

def scan_directory(folder_path):
    folder=Path(folder_path); results=[]
    if not folder.is_dir(): return results
    for path in folder.rglob("*"):
        if path.is_file() and path.suffix.lower() in SUPPORTED_EXTENSIONS:
            results.extend(scan_file(path))
    return results

def scan_uploaded_files(uploaded_files):
    results=[]; skipped=0
    for name,data in uploaded_files:
        try: text=data.decode("utf-8-sig")
        except UnicodeDecodeError:
            try: text=data.decode("latin-1")
            except UnicodeDecodeError: skipped+=1; continue
        results.extend(scan_text(name,text))
    return results,skipped
