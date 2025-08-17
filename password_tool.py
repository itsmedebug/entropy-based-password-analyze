#!/usr/bin/env python3
# ------------------------------------------------------------
# Password Strength Analysis Tool (CLI)
# Author/Credits: sudhanshu thakur
# Year: 2025
# ------------------------------------------------------------

import math
import os
import hashlib
import re
import string
import secrets
from datetime import datetime, timedelta

CREDIT = "sudha shu thakur"
ALLOWED_SPECIALS = "!@#$%^&*"
COMMON_PASSWORDS = {
    "123456","password","12345678","qwerty","abc123","password1","111111","123123",
    "iloveyou","admin","welcome","letmein","monkey","dragon","football"
}

def banner():
    print("="*60)
    print(" Password Strength Analysis Tool ".center(60, "="))
    print(f"  Credits: {CREDIT}".center(60))
    print("="*60)

def calculate_entropy(password):
    charset = 0
    if any(c.islower() for c in password): charset += 26
    if any(c.isupper() for c in password): charset += 26
    if any(c.isdigit() for c in password): charset += 10
    if any(c in ALLOWED_SPECIALS for c in password): charset += len(ALLOWED_SPECIALS)
    if charset == 0: return 0
    return round(len(password) * math.log2(charset), 2)

def explain_strength(strength, pw):
    tips_weak, tips_mod = [], []
    tips_strong = ["Password is long enough with good character diversity."]
    if len(pw) < 8:
        tips_weak.append("Too short (less than 8 characters).")
    if pw.isalpha():
        tips_weak.append("Only letters; add digits and symbols.")
    if pw.isdigit():
        tips_weak.append("Only digits; add letters and symbols.")
    if not any(c in ALLOWED_SPECIALS for c in pw):
        tips_mod.append(f"Consider adding special characters like: {ALLOWED_SPECIALS}")
    if not any(c.isupper() for c in pw):
        tips_mod.append("Consider adding uppercase letters.")
    if not any(c.islower() for c in pw):
        tips_mod.append("Consider adding lowercase letters.")
    if not any(c.isdigit() for c in pw):
        tips_mod.append("Consider adding digits.")
    if strength=="Weak" and tips_weak: return "\n".join(tips_weak)
    if strength=="Moderate" and tips_mod: return "\n".join(tips_mod)
    return "\n".join(tips_strong)

def classify_entropy(entropy, password):
    score = min(100, int(entropy))
    strength = "Strong" if score>=60 else "Moderate" if score>=40 else "Weak"
    reason = explain_strength(strength, password)
    return strength, score, reason

def estimate_crack_time(entropy):
    guesses = 2**entropy if entropy>0 else 0
    guesses_per_second = 1e10
    seconds = int(guesses/guesses_per_second) if guesses>0 else 0
    return str(timedelta(seconds=seconds))

def has_patterns(password):
    p=password.lower()
    if any(x in p for x in ["1234","abcd","qwerty","1111","0000"]):
        return True
    if re.search(r"(.)\1{2,}",password): return True
    letters="abcdefghijklmnopqrstuvwxyz"; digits="0123456789"
    for i in range(len(p)-3):
        chunk=p[i:i+4]
        if chunk in letters or chunk in digits:
            return True
    return False

def contains_personal_info(password, context_data):
    for item in context_data:
        if len(item)>=3 and item.lower() in password.lower():
            return True
    return False

def generate_strong_password(length=14):
    if length<8: length=12
    alphabet=string.ascii_letters+string.digits+ALLOWED_SPECIALS
    choices=[
        secrets.choice(string.ascii_lowercase),
        secrets.choice(string.ascii_uppercase),
        secrets.choice(string.digits),
        secrets.choice(ALLOWED_SPECIALS),
    ]
    remaining=[secrets.choice(alphabet) for _ in range(max(0,length-4))]
    chars=choices+remaining
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)

def show_tips():
    return (
        "[!] Tip: Avoid common words or patterns like 'password', '1234'.\n"
        "[!] Tip: Use a mix of uppercase, lowercase, numbers, and symbols.\n"
        f"[!] Tip: Special characters like {ALLOWED_SPECIALS} are recommended.\n"
        "[!] Tip: Prefer 12–16+ characters for stronger security."
    )

def save_password_analysis(pw, context_data, output_file="password.txt"):
    entropy=calculate_entropy(pw)
    strength,score,reason=classify_entropy(entropy,pw)
    crack_time=estimate_crack_time(entropy)
    suggested=generate_strong_password(max(12,len(pw)+2))
    now=datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    lines=[
        f"--- Password Analysis Report ({now}) ---",
        f"Credits: {CREDIT}",
        f"Context Info: {' | '.join(context_data) if context_data else 'N/A'}",
        f"Password: {'*'*len(pw)}",
        f"Entropy: {entropy} bits",
        f"Strength: {strength} ({score}/100)",
        f"Estimated Crack Time: {crack_time}",
        f"Reason: {reason}",
    ]
    if pw in COMMON_PASSWORDS: lines.append("[!] Warning: Common password!")
    if has_patterns(pw): lines.append("[!] Warning: Predictable pattern detected.")
    if contains_personal_info(pw, context_data): lines.append("[!] Warning: Personal/context info found.")
    if strength!="Strong": lines.append(f"[+] Suggested Strong Password: {suggested}")
    lines.append(show_tips())
    with open(output_file,"w",encoding="utf-8") as f: f.write("\n".join(lines))
    print("\n".join(lines)); print(f"\n[✓] Analysis saved to '{output_file}'")

def scan_password_file(filepath, context_data, redact=False, encrypt=False):
    try:
        with open(filepath,"r",encoding="utf-8") as f: lines=f.readlines()
    except Exception as e:
        print(f"Error reading file: {e}"); return
    seen_hashes=set(); report=[]
    now=datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    filename=os.path.basename(filepath).split(".")[0]
    report_file=f"{filename}_report.txt"
    header=[
        f"--- Password File Scan Report ({now}) ---",
        f"Credits: {CREDIT}",
        f"File Scanned: {filepath}",
        f"Context Info: {' | '.join(context_data) if context_data else 'N/A'}",""
    ]
    for raw in lines:
        pw=raw.strip()
        if not pw: continue
        sha=hashlib.sha256(pw.encode("utf-8")).hexdigest()
        duplicate=sha in seen_hashes; seen_hashes.add(sha)
        entropy=calculate_entropy(pw)
        strength,score,reason=classify_entropy(entropy,pw)
        crack_time=estimate_crack_time(entropy)
        if redact: display_pw="*"*len(pw)
        elif encrypt: display_pw=sha
        else: display_pw=pw
        report+=[
            f"Password: {display_pw}",
            f"Strength: {strength} ({score}/100)",
            f"Entropy: {entropy} bits",
            f"Estimated Crack Time: {crack_time}",
            f"Reason: {reason}"
        ]
        if pw in COMMON_PASSWORDS: report.append("[!] Common password warning!")
        if has_patterns(pw): report.append("[!] Pattern detected!")
        if contains_personal_info(pw, context_data): report.append("[!] Personal info found!")
        if duplicate: report.append("[!] Duplicate password detected!")
        if strength!="Strong": report.append(f"[+] Suggested Strong Password: {generate_strong_password(max(12,len(pw)+2))}")
        report.append("-"*60)
    with open(report_file,"w",encoding="utf-8") as rf: rf.write("\n".join(header+report))
    print(f"\n[✓] File scan report saved to '{report_file}'")

def main():
    banner()
    print("Optional: Enter your name, birthdate, or email (press Enter to skip):")
    user_input=input("Context Info: ").strip()
    context_data=re.split(r'\\W+',user_input) if user_input else []
    while True:
        print("\n--- Password Strength Tool ---")
        print("1. Check a password")
        print("2. Scan a password file")
        print("3. Generate strong password")
        print("4. Exit")
        choice=input("Choose an option: ").strip()
        if choice=="1":
            pw=input("Enter password: ").strip()
            save_password_analysis(pw,context_data)
        elif choice=="2":
            path=input("Enter path to password file (.txt): ").strip()
            redact=input("Redact passwords in output? (y/n): ").lower().startswith("y")
            encrypt=input("Encrypt passwords in output? (y/n): ").lower().startswith("y")
            scan_password_file(path,context_data,redact=redact,encrypt=encrypt)
        elif choice=="3":
            print(f"[✓] Suggested Strong Password: {generate_strong_password()}")
        elif choice=="4":
            print("Bye!"); break
        else:
            print("Invalid option.")

if __name__=="__main__":
    main()
