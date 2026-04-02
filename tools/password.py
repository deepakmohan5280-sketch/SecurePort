import string
import random
import math

def calculate_entropy(password):
    if not password: return 0
    char_classes = 0
    if any(c.islower() for c in password): char_classes += 26
    if any(c.isupper() for c in password): char_classes += 26
    if any(c.isdigit() for c in password): char_classes += 10
    if any(c in string.punctuation for c in password): char_classes += len(string.punctuation)
    
    if char_classes == 0:
        return 0
    return len(password) * math.log2(char_classes)

def password_strength(password):
    entropy = calculate_entropy(password)
    length = len(password)
    
    if entropy < 40 or length < 8:
        return {"strength": "Weak", "color": "#ff4d4d", "entropy": entropy}
    elif entropy < 60 or length < 12:
        return {"strength": "Medium", "color": "#ffa64d", "entropy": entropy}
    elif entropy < 80:
        return {"strength": "Strong", "color": "#4dff4d", "entropy": entropy}
    else:
        return {"strength": "Very Strong", "color": "#4da6ff", "entropy": entropy}

def generate_strong_password(length=16, use_upper=True, use_lower=True, use_digits=True, use_symbols=True):
    chars = ""
    if use_lower: chars += string.ascii_lowercase
    if use_upper: chars += string.ascii_uppercase
    if use_digits: chars += string.digits
    if use_symbols: chars += "!@#$%^&*()-_=+"
    
    if not chars:
        return ""
        
    return "".join(random.choice(chars) for _ in range(length))
