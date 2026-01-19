"""
Advanced Password Analyzer with additional security features
"""
import math
import re
import hashlib
import secrets
import string
from datetime import datetime
from collections import Counter
from typing import Dict, List, Tuple, Optional
import zxcvbn  # You'll need to install: pip install zxcvbn

class AdvancedPasswordAnalyzer:
    def __init__(self):
        self.common_passwords = self.load_common_passwords()
        self.keyboard_patterns = self.load_keyboard_patterns()
        self.language_patterns = self.load_language_patterns()
        
    def load_common_passwords(self) -> set:
        """Load common passwords from file or return default set"""
        try:
            with open('common_passwords.txt', 'r') as f:
                return set(line.strip().lower() for line in f if line.strip())
        except FileNotFoundError:
            # Return a default set of common passwords
            return {
                "password", "123456", "12345678", "1234", "qwerty", "12345",
                "dragon", "baseball", "football", "letmein", "monkey", "abc123",
                "mustang", "michael", "shadow", "master", "jennifer", "111111",
                "2000", "jordan", "superman", "harley", "1234567", "freedom",
                "admin", "welcome", "login", "pass", "123", "123123", "trustno1"
            }
    
    def load_keyboard_patterns(self) -> List[str]:
        """Load common keyboard patterns"""
        return [
            "qwerty", "asdfgh", "zxcvbn", "qazwsx", "123qwe",
            "1qaz2wsx", "1q2w3e4r", "!qaz@wsx", "qwertyuiop",
            "password", "admin123", "letmein", "welcome"
        ]
    
    def load_language_patterns(self) -> Dict[str, List[str]]:
        """Load common words in different languages"""
        return {
            "english": ["password", "admin", "welcome", "login", "secret"],
            "spanish": ["contraseña", "administrador", "bienvenido"],
            "french": ["motdepasse", "administrateur", "bienvenue"],
            "german": ["passwort", "administrator", "willkommen"]
        }
    
    def analyze_with_zxcvbn(self, password: str) -> Dict:
        """Use zxcvbn library for advanced password strength estimation"""
        try:
            import zxcvbn
            result = zxcvbn.zxcvbn(password)
            
            return {
                "score": result['score'],  # 0-4
                "guesses": result['guesses'],
                "guesses_log10": result['guesses_log10'],
                "crack_times_seconds": result['crack_times_seconds'],
                "crack_times_display": result['crack_times_display'],
                "feedback": result['feedback'],
                "sequence": result['sequence']
            }
        except ImportError:
            # Fallback if zxcvbn is not installed
            return {
                "score": 0,
                "guesses": 0,
                "guesses_log10": 0,
                "crack_times_seconds": {},
                "crack_times_display": {},
                "feedback": {"warning": "", "suggestions": []},
                "sequence": []
            }
    
    def calculate_advanced_entropy(self, password: str) -> Dict:
        """Calculate multiple entropy measures"""
        if not password:
            return {
                "shannon": 0,
                "min_entropy": 0,
                "guessing_entropy": 0
            }
        
        # Shannon entropy
        freq = Counter(password)
        total = len(password)
        shannon = -sum((count/total) * math.log2(count/total) 
                      for count in freq.values())
        
        # Min-entropy (worst-case scenario)
        max_prob = max(freq.values()) / total
        min_entropy = -math.log2(max_prob) if max_prob > 0 else 0
        
        # Guessing entropy approximation
        guessing_entropy = self.estimate_guessing_entropy(password)
        
        return {
            "shannon": round(shannon, 2),
            "min_entropy": round(min_entropy, 2),
            "guessing_entropy": round(guessing_entropy, 2),
            "effective_length": self.calculate_effective_length(password)
        }
    
    def estimate_guessing_entropy(self, password: str) -> float:
        """Estimate the number of guesses needed on average"""
        # Simplified estimation
        length = len(password)
        
        # Character set size estimation
        charsets = {
            'lower': any(c.islower() for c in password),
            'upper': any(c.isupper() for c in password),
            'digit': any(c.isdigit() for c in password),
            'special': any(not c.isalnum() for c in password)
        }
        
        charset_size = 0
        if charsets['lower']: charset_size += 26
        if charsets['upper']: charset_size += 26
        if charsets['digit']: charset_size += 10
        if charsets['special']: charset_size += 32
        
        if charset_size == 0:
            charset_size = 26  # Assume lowercase only
        
        # Approximate guessing entropy
        return length * math.log2(charset_size)
    
    def calculate_effective_length(self, password: str) -> int:
        """Calculate effective length after removing patterns"""
        # Remove sequential characters
        cleaned = password
        patterns_removed = 0
        
        # Remove obvious sequences
        sequences = [r'(abc|bcd|cde|def|efg|fgh|ghi|hij|ijk|jkl|klm|lmn|mno|nop|opq|pqr|qrs|rst|stu|tuv|uvw|vwx|wxy|xyz)',
                    r'(012|123|234|345|456|567|678|789|890)',
                    r'(qwer|wert|erty|rtyu|tyui|yuio|uiop)',
                    r'(asdf|sdfg|dfgh|fghj|ghjk|hjkl)',
                    r'(zxcv|xcvb|cvbn|vbnm)']
        
        for pattern in sequences:
            matches = re.findall(pattern, password.lower())
            patterns_removed += len(matches)
            cleaned = re.sub(pattern, '', cleaned, flags=re.IGNORECASE)
        
        # Remove repeated characters
        repeated = re.findall(r'(.)\1{2,}', password)
        patterns_removed += len(repeated)
        cleaned = re.sub(r'(.)\1{2,}', '', password)
        
        effective_len = len(cleaned) + patterns_removed
        
        return max(effective_len, len(password) // 2)
    
    def detect_leaked_password(self, password: str) -> Dict:
        """Check if password appears in known breaches"""
        # Note: In production, use HaveIBeenPwned API or similar
        # This is a simplified local check
        
        # Create SHA-1 hash of password
        sha1_hash = hashlib.sha1(password.encode()).hexdigest().upper()
        
        # Check against common leaked passwords (simplified)
        common_hashes = {
            hashlib.sha1(pw.encode()).hexdigest().upper()
            for pw in self.common_passwords
        }
        
        is_leaked = sha1_hash in common_hashes
        
        return {
            "is_leaked": is_leaked,
            "hash_prefix": sha1_hash[:5],  # For HaveIBeenPwned API
            "suggestions": [
                "Change password immediately if found in breaches",
                "Use unique passwords for different sites",
                "Enable two-factor authentication"
            ] if is_leaked else ["No known breaches detected"]
        }
    
    def generate_passphrase(self, word_count: int = 4) -> str:
        """Generate a memorable passphrase"""
        # Common word list for passphrases
        word_list = [
            "correct", "horse", "battery", "staple", "purple", "dragon",
            "sunshine", "mountain", "keyboard", "guitar", "elephant",
            "waterfall", "chocolate", "butterfly", "sunflower", "rainbow",
            "whisper", "thunder", "silence", "velocity", "quantum",
            "galaxy", "nebula", "pulsar", "photon", "electron"
        ]
        
        # Select random words
        words = secrets.SystemRandom().sample(word_list, word_count)
        
        # Add separators and capitalize
        separators = ["-", "_", ".", "!", "@", "#", "$", "%", "&", "*"]
        separator = secrets.choice(separators)
        
        # Capitalize some words randomly
        words = [w.capitalize() if secrets.randbelow(2) else w for w in words]
        
        # Add a number
        number = secrets.randbelow(90) + 10
        
        # Construct passphrase
        passphrase = separator.join(words) + str(number)
        
        return passphrase
    
    def comprehensive_analysis(self, password: str) -> Dict:
        """Perform comprehensive password analysis"""
        if not password:
            return self.empty_comprehensive_result()
        
        # Basic analysis
        basic = self.basic_analysis(password)
        
        # Advanced analysis with zxcvbn
        zxcvbn_result = self.analyze_with_zxcvbn(password)
        
        # Entropy analysis
        entropy = self.calculate_advanced_entropy(password)
        
        # Leak check
        leak_check = self.detect_leaked_password(password)
        
        # Pattern analysis
        patterns = self.analyze_patterns(password)
        
        # Generate recommendations
        recommendations = self.generate_comprehensive_recommendations(
            basic, zxcvbn_result, entropy, leak_check, patterns
        )
        
        # Calculate final score (weighted average)
        final_score = self.calculate_final_score(
            basic['score'],
            zxcvbn_result['score'] * 25,  # Convert 0-4 to 0-100
            entropy['shannon'] * 10,      # Scale entropy
            patterns['score']
        )
        
        return {
            "basic": basic,
            "zxcvbn": zxcvbn_result,
            "entropy": entropy,
            "leak_check": leak_check,
            "patterns": patterns,
            "recommendations": recommendations,
            "final_score": min(100, max(0, final_score)),
            "strength_category": self.get_strength_category(final_score),
            "timestamp": datetime.now().isoformat(),
            "metadata": {
                "version": "2.0",
                "analysis_method": "comprehensive"
            }
        }
    
    def basic_analysis(self, password: str) -> Dict:
        """Basic password analysis"""
        length = len(password)
        has_upper = bool(re.search(r'[A-Z]', password))
        has_lower = bool(re.search(r'[a-z]', password))
        has_digit = bool(re.search(r'\d', password))
        has_special = bool(re.search(r'[^A-Za-z0-9]', password))
        
        # Calculate basic score
        score = 0
        score += min(length * 2, 30)  # Length score
        
        variety = sum([has_upper, has_lower, has_digit, has_special])
        score += variety * 10  # Variety score
        
        # Deduct for common passwords
        if password.lower() in self.common_passwords:
            score = max(0, score - 50)
        
        return {
            "length": length,
            "has_upper": has_upper,
            "has_lower": has_lower,
            "has_digit": has_digit,
            "has_special": has_special,
            "score": score,
            "variety": variety
        }
    
    def analyze_patterns(self, password: str) -> Dict:
        """Analyze password for common patterns"""
        patterns_found = []
        
        # Check keyboard patterns
        for pattern in self.keyboard_patterns:
            if pattern in password.lower():
                patterns_found.append(f"Keyboard pattern: {pattern}")
        
        # Check language patterns
        for lang, words in self.language_patterns.items():
            for word in words:
                if word in password.lower():
                    patterns_found.append(f"{lang.capitalize()} word: {word}")
        
        # Check sequences
        if re.search(r'(abc|bcd|cde|def|efg)', password.lower()):
            patterns_found.append("Alphabetical sequence")
        
        if re.search(r'(012|123|234|345|456)', password):
            patterns_found.append("Numerical sequence")
        
        # Check repeated characters
        if re.search(r'(.)\1{2,}', password):
            patterns_found.append("Repeated characters")
        
        # Calculate pattern score (higher is worse)
        pattern_score = max(0, 100 - len(patterns_found) * 15)
        
        return {
            "patterns_found": patterns_found,
            "pattern_count": len(patterns_found),
            "score": pattern_score
        }
    
    def generate_comprehensive_recommendations(self, basic, zxcvbn, 
                                              entropy, leak_check, patterns) -> List[str]:
        """Generate comprehensive recommendations"""
        recommendations = []
        
        # Length recommendations
        if basic['length'] < 12:
            recommendations.append(f"Increase password length from {basic['length']} to at least 12 characters")
        
        # Variety recommendations
        if basic['variety'] < 3:
            recommendations.append("Add more character types (uppercase, lowercase, numbers, symbols)")
        
        # Pattern recommendations
        if patterns['pattern_count'] > 0:
            recommendations.append("Avoid common patterns and sequences")
        
        # Leak recommendations
        if leak_check['is_leaked']:
            recommendations.append("This password appears in known breaches - CHANGE IMMEDIATELY")
        
        # zxcvbn feedback
        if zxcvbn['feedback'] and zxcvbn['feedback'].get('suggestions'):
            recommendations.extend(zxcvbn['feedback']['suggestions'])
        
        # Entropy recommendations
        if entropy['shannon'] < 60:
            recommendations.append("Increase password complexity to achieve higher entropy")
        
        # General recommendations
        if basic['score'] < 75:
            recommendations.append("Consider using a password manager")
            recommendations.append("Enable two-factor authentication where available")
            recommendations.append("Use unique passwords for different accounts")
        
        return recommendations[:10]  # Limit to 10 recommendations
    
    def calculate_final_score(self, basic_score, zxcvbn_score, 
                             entropy_score, pattern_score) -> float:
        """Calculate weighted final score"""
        weights = {
            'basic': 0.3,
            'zxcvbn': 0.3,
            'entropy': 0.2,
            'pattern': 0.2
        }
        
        final_score = (
            basic_score * weights['basic'] +
            zxcvbn_score * weights['zxcvbn'] +
            entropy_score * weights['entropy'] +
            pattern_score * weights['pattern']
        )
        
        return final_score
    
    def get_strength_category(self, score: float) -> str:
        """Get strength category based on score"""
        if score >= 90:
            return "Excellent"
        elif score >= 80:
            return "Very Strong"
        elif score >= 70:
            return "Strong"
        elif score >= 60:
            return "Good"
        elif score >= 50:
            return "Fair"
        elif score >= 30:
            return "Weak"
        else:
            return "Very Weak"
    
    def empty_comprehensive_result(self) -> Dict:
        """Return empty comprehensive result"""
        return {
            "basic": {
                "length": 0,
                "has_upper": False,
                "has_lower": False,
                "has_digit": False,
                "has_special": False,
                "score": 0,
                "variety": 0
            },
            "zxcvbn": {
                "score": 0,
                "guesses": 0,
                "crack_times_display": {},
                "feedback": {"warning": "", "suggestions": []}
            },
            "entropy": {
                "shannon": 0,
                "min_entropy": 0,
                "guessing_entropy": 0
            },
            "leak_check": {
                "is_leaked": False,
                "suggestions": []
            },
            "patterns": {
                "patterns_found": [],
                "pattern_count": 0,
                "score": 0
            },
            "recommendations": ["Enter a password to analyze"],
            "final_score": 0,
            "strength_category": "Very Weak",
            "timestamp": datetime.now().isoformat()
        }