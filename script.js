// Password Strength Checker - Main JavaScript

document.addEventListener('DOMContentLoaded', function() {
    // DOM Elements
    const passwordInput = document.getElementById('passwordInput');
    const togglePasswordBtn = document.getElementById('togglePassword');
    const generatePasswordBtn = document.getElementById('generatePassword');
    const analyzeBtn = document.getElementById('analyzeBtn');
    const meterFill = document.getElementById('meterFill');
    const strengthLabel = document.getElementById('strengthLabel');
    const scoreValue = document.getElementById('scoreValue');
    const entropyValue = document.getElementById('entropyValue');
    const feedbackContent = document.getElementById('feedbackContent');
    const recommendationsList = document.getElementById('recommendationsList');
    const suggestionsGrid = document.getElementById('suggestionsGrid');
    const moreSuggestionsBtn = document.getElementById('moreSuggestions');
    
    // Attack time elements
    const onlineTime = document.getElementById('onlineTime');
    const offlineTime = document.getElementById('offlineTime');
    const gpuTime = document.getElementById('gpuTime');
    const distributedTime = document.getElementById('distributedTime');
    const securityTip = document.getElementById('securityTip');
    
    // Modal elements
    const passwordModal = document.getElementById('passwordModal');
    const generatedPasswordInput = document.getElementById('generatedPassword');
    const copyGeneratedBtn = document.getElementById('copyGenerated');
    const usePasswordBtn = document.getElementById('usePassword');
    const regeneratePasswordBtn = document.getElementById('regeneratePassword');
    const closeModalBtn = document.querySelector('.close-modal');
    
    // Requirement elements
    const requirementElements = {
        length: document.getElementById('req-length'),
        uppercase: document.getElementById('req-uppercase'),
        lowercase: document.getElementById('req-lowercase'),
        numbers: document.getElementById('req-numbers'),
        special: document.getElementById('req-special'),
        unique: document.getElementById('req-unique')
    };
    
    // Password visibility toggle
    togglePasswordBtn.addEventListener('click', function() {
        const type = passwordInput.getAttribute('type') === 'password' ? 'text' : 'password';
        passwordInput.setAttribute('type', type);
        this.innerHTML = type === 'password' ? '<i class="fas fa-eye"></i>' : '<i class="fas fa-eye-slash"></i>';
    });
    
    // Generate password button
    generatePasswordBtn.addEventListener('click', generateAndShowPassword);
    
    // Analyze password button
    analyzeBtn.addEventListener('click', analyzePassword);
    
    // Analyze on Enter key
    passwordInput.addEventListener('keyup', function(event) {
        if (event.key === 'Enter') {
            analyzePassword();
        }
        // Real-time validation
        validateRequirements(this.value);
    });
    
    // More suggestions button
    moreSuggestionsBtn.addEventListener('click', generatePasswordSuggestions);
    
    // Modal buttons
    copyGeneratedBtn.addEventListener('click', copyGeneratedPassword);
    usePasswordBtn.addEventListener('click', useGeneratedPassword);
    regeneratePasswordBtn.addEventListener('click', generateAndShowPassword);
    closeModalBtn.addEventListener('click', closeModal);
    
    // Close modal when clicking outside
    window.addEventListener('click', function(event) {
        if (event.target === passwordModal) {
            closeModal();
        }
    });
    
    // Initialize
    generatePasswordSuggestions();
    
    // Function to analyze password
    function analyzePassword() {
        const password = passwordInput.value.trim();
        
        if (!password) {
            showError('Please enter a password to analyze');
            return;
        }
        
        // Show loading state
        analyzeBtn.innerHTML = '<i class="fas fa-spinner fa-spin"></i> Analyzing...';
        analyzeBtn.disabled = true;
        
        // Simulate analysis delay
        setTimeout(() => {
            const analysis = analyzePasswordStrength(password);
            updateUI(analysis);
            
            // Reset button
            analyzeBtn.innerHTML = '<i class="fas fa-search"></i> Analyze Security';
            analyzeBtn.disabled = false;
        }, 800);
    }
    
    // Password strength analysis function
    function analyzePasswordStrength(password) {
        const analysis = {
            password: password,
            length: password.length,
            score: 0,
            entropy: 0,
            strength: 'Very Weak',
            feedback: [],
            recommendations: [],
            attackTimes: {},
            requirements: {
                length: password.length >= 12,
                uppercase: /[A-Z]/.test(password),
                lowercase: /[a-z]/.test(password),
                numbers: /\d/.test(password),
                special: /[!@#$%^&*()_+\-=\[\]{};':"\\|,.<>\/?]/.test(password),
                unique: !/(.)\1{2,}/.test(password) && !/(123|abc|qwerty|password)/i.test(password)
            }
        };
        
        // Calculate score based on criteria
        let score = 0;
        
        // Length score (max 30 points)
        score += Math.min(password.length * 2, 30);
        
        // Character variety score (max 40 points)
        let varietyScore = 0;
        if (analysis.requirements.uppercase) varietyScore += 10;
        if (analysis.requirements.lowercase) varietyScore += 10;
        if (analysis.requirements.numbers) varietyScore += 10;
        if (analysis.requirements.special) varietyScore += 10;
        score += varietyScore;
        
        // Complexity score (max 30 points)
        let complexityScore = 0;
        
        // Check for patterns
        const hasNoSequential = !/(abc|bcd|cde|def|efg|fgh|ghi|hij|ijk|jkl|klm|lmn|mno|nop|opq|pqr|qrs|rst|stu|tuv|uvw|vwx|wxy|xyz|012|123|234|345|456|567|678|789)/i.test(password);
        const hasNoRepeated = !/(.)\1{2,}/.test(password);
        const hasNoCommon = !/(password|123456|qwerty|letmein|welcome|admin|login|monkey)/i.test(password);
        
        if (hasNoSequential) complexityScore += 10;
        if (hasNoRepeated) complexityScore += 10;
        if (hasNoCommon) complexityScore += 10;
        
        score += complexityScore;
        
        analysis.score = Math.min(Math.max(score, 0), 100);
        
        // Calculate entropy
        let charsetSize = 0;
        if (analysis.requirements.lowercase) charsetSize += 26;
        if (analysis.requirements.uppercase) charsetSize += 26;
        if (analysis.requirements.numbers) charsetSize += 10;
        if (analysis.requirements.special) charsetSize += 32;
        
        analysis.entropy = Math.round(password.length * Math.log2(charsetSize || 1));
        
        // Determine strength level
        if (analysis.score >= 90) analysis.strength = 'Very Strong';
        else if (analysis.score >= 75) analysis.strength = 'Strong';
        else if (analysis.score >= 60) analysis.strength = 'Good';
        else if (analysis.score >= 40) analysis.strength = 'Fair';
        else if (analysis.score >= 20) analysis.strength = 'Weak';
        else analysis.strength = 'Very Weak';
        
        // Generate feedback
        generateFeedback(analysis);
        
        // Calculate attack times
        analysis.attackTimes = calculateAttackTimes(analysis.entropy, password.length);
        
        return analysis;
    }
    
    // Generate feedback based on analysis
    function generateFeedback(analysis) {
        analysis.feedback = [];
        analysis.recommendations = [];
        
        // Positive feedback
        if (analysis.length >= 16) {
            analysis.feedback.push(`Excellent length! ${analysis.length} characters provides strong protection.`);
        } else if (analysis.length >= 12) {
            analysis.feedback.push(`Good password length at ${analysis.length} characters.`);
        } else {
            analysis.feedback.push(`Password is too short (${analysis.length} characters). Aim for at least 12 characters.`);
            analysis.recommendations.push("Increase password length to at least 12 characters");
        }
        
        // Character variety feedback
        const varietyCount = [
            analysis.requirements.uppercase,
            analysis.requirements.lowercase,
            analysis.requirements.numbers,
            analysis.requirements.special
        ].filter(Boolean).length;
        
        if (varietyCount === 4) {
            analysis.feedback.push("Great character variety! Using uppercase, lowercase, numbers, and symbols.");
        } else if (varietyCount >= 3) {
            analysis.feedback.push("Good character variety. Consider adding more character types.");
        } else {
            analysis.feedback.push("Limited character variety. Add more character types to strengthen your password.");
            analysis.recommendations.push("Include a mix of uppercase letters, lowercase letters, numbers, and symbols");
        }
        
        // Entropy feedback
        if (analysis.entropy >= 100) {
            analysis.feedback.push(`Outstanding entropy! ${analysis.entropy} bits provides exceptional security.`);
        } else if (analysis.entropy >= 80) {
            analysis.feedback.push(`Good entropy level at ${analysis.entropy} bits.`);
        } else if (analysis.entropy >= 60) {
            analysis.feedback.push(`Moderate entropy (${analysis.entropy} bits). Consider increasing complexity.`);
            analysis.recommendations.push("Increase password complexity to achieve higher entropy");
        } else {
            analysis.feedback.push(`Low entropy (${analysis.entropy} bits). This password could be cracked quickly.`);
            analysis.recommendations.push("Significantly increase password complexity and length");
        }
        
        // Pattern feedback
        if (!analysis.requirements.unique) {
            analysis.feedback.push("Password contains common patterns or repeated characters.");
            analysis.recommendations.push("Avoid common words, sequences, and repeated characters");
        } else {
            analysis.feedback.push("No obvious patterns detected. Good job avoiding common sequences!");
        }
        
        // Additional recommendations
        if (analysis.score < 75) {
            analysis.recommendations.push("Consider using a passphrase with random words (e.g., 'CorrectHorseBatteryStaple')");
            analysis.recommendations.push("Avoid using personal information like names, birthdays, or addresses");
            analysis.recommendations.push("Use a password manager to generate and store complex passwords");
        }
        
        if (analysis.score >= 90) {
            analysis.feedback.push("This is an exceptionally strong password! Consider using it for critical accounts.");
        }
    }
    
    // Calculate estimated attack times
    function calculateAttackTimes(entropy, length) {
        // Calculate total possible combinations
        const combinations = Math.pow(2, entropy);
        
        // Attack speeds (attempts per second)
        const speeds = {
            online: 10,          // 10 attempts/sec (throttled online attack)
            offline: 10000,      // 10K attempts/sec (fast hash offline)
            gpu: 1e10,          // 10B attempts/sec (GPU cluster)
            distributed: 1e14    // 100T attempts/sec (distributed network)
        };
        
        // Calculate time in seconds
        const times = {};
        for (const [type, speed] of Object.entries(speeds)) {
            const seconds = combinations / speed;
            times[type] = formatTime(seconds);
        }
        
        return times;
    }
    
    // Format time in human readable format
    function formatTime(seconds) {
        if (seconds < 1) return "Instant";
        if (seconds < 60) return `${Math.round(seconds)} sec`;
        
        const minutes = seconds / 60;
        if (minutes < 60) return `${Math.round(minutes)} min`;
        
        const hours = minutes / 60;
        if (hours < 24) return `${Math.round(hours)} hours`;
        
        const days = hours / 24;
        if (days < 365) return `${Math.round(days)} days`;
        
        const years = days / 365;
        if (years < 1000) return `${years.toFixed(1)} years`;
        
        const millennia = years / 1000;
        if (millennia < 1e6) return `${millennia.toFixed(1)} millennia`;
        
        return ">1 million years";
    }
    
    // Update UI with analysis results
    function updateUI(analysis) {
        // Update strength meter
        const percentage = analysis.score;
        meterFill.style.width = `${percentage}%`;
        
        // Update meter color based on strength
        let meterColor;
        if (percentage >= 90) meterColor = 'linear-gradient(90deg, #00ffaa, #00aaff)';
        else if (percentage >= 75) meterColor = 'linear-gradient(90deg, #aaff00, #00ffaa)';
        else if (percentage >= 60) meterColor = 'linear-gradient(90deg, #ffaa00, #aaff00)';
        else if (percentage >= 40) meterColor = 'linear-gradient(90deg, #ff5555, #ffaa00)';
        else meterColor = 'linear-gradient(90deg, #990000, #ff5555)';
        
        meterFill.style.background = meterColor;
        
        // Update strength label and color
        strengthLabel.textContent = analysis.strength;
        strengthLabel.style.color = getStrengthColor(analysis.strength);
        strengthLabel.style.background = getStrengthBackground(analysis.strength);
        
        // Update score and entropy
        scoreValue.textContent = `${analysis.score}/100`;
        entropyValue.textContent = analysis.entropy;
        
        // Update attack times
        onlineTime.textContent = analysis.attackTimes.online;
        offlineTime.textContent = analysis.attackTimes.offline;
        gpuTime.textContent = analysis.attackTimes.gpu;
        distributedTime.textContent = analysis.attackTimes.distributed;
        
        // Update attack time colors based on security
        updateAttackTimeColors(analysis.attackTimes);
        
        // Update feedback
        feedbackContent.innerHTML = analysis.feedback
            .map(fb => `<p><i class="fas fa-chevron-right"></i> ${fb}</p>`)
            .join('');
        
        // Update recommendations
        recommendationsList.innerHTML = analysis.recommendations
            .map(rec => `
                <div class="recommendation">
                    <i class="fas fa-exclamation-circle"></i>
                    <p>${rec}</p>
                </div>
            `)
            .join('');
        
        // Update security tip
        updateSecurityTip(analysis.score);
        
        // Update requirement indicators
        updateRequirementIndicators(analysis.requirements);
    }
    
    // Get color based on strength
    function getStrengthColor(strength) {
        switch(strength) {
            case 'Very Strong': return '#00ffaa';
            case 'Strong': return '#00aaff';
            case 'Good': return '#aaff00';
            case 'Fair': return '#ffaa00';
            case 'Weak': return '#ff5555';
            case 'Very Weak': return '#ff0000';
            default: return '#a0a0c0';
        }
    }
    
    // Get background based on strength
    function getStrengthBackground(strength) {
        const color = getStrengthColor(strength);
        return `rgba(${hexToRgb(color)}, 0.1)`;
    }
    
    // Convert hex to rgb
    function hexToRgb(hex) {
        const result = /^#?([a-f\d]{2})([a-f\d]{2})([a-f\d]{2})$/i.exec(hex);
        return result ? 
            `${parseInt(result[1], 16)}, ${parseInt(result[2], 16)}, ${parseInt(result[3], 16)}` 
            : '0, 0, 0';
    }
    
    // Update attack time colors
    function updateAttackTimeColors(times) {
        const elements = [onlineTime, offlineTime, gpuTime, distributedTime];
        const timeValues = Object.values(times);
        
        elements.forEach((element, index) => {
            const time = timeValues[index];
            
            if (time.includes('Instant') || time.includes('sec') || time.includes('min')) {
                element.style.color = '#ff5555';
                element.style.background = 'rgba(255, 85, 85, 0.1)';
            } else if (time.includes('hours') || time.includes('days')) {
                element.style.color = '#ffaa00';
                element.style.background = 'rgba(255, 170, 0, 0.1)';
            } else if (time.includes('years') || time.includes('millennia')) {
                element.style.color = '#4CAF50';
                element.style.background = 'rgba(76, 175, 80, 0.1)';
            } else {
                element.style.color = '#00aaff';
                element.style.background = 'rgba(0, 170, 255, 0.1)';
            }
        });
    }
    
    // Update security tip
    function updateSecurityTip(score) {
        if (score >= 90) {
            securityTip.innerHTML = '<strong>Excellent security!</strong> This password would take millions of years to crack with current technology.';
        } else if (score >= 75) {
            securityTip.innerHTML = '<strong>Strong password.</strong> Consider using two-factor authentication for critical accounts.';
        } else if (score >= 60) {
            securityTip.innerHTML = '<strong>Moderate security.</strong> This password could be improved with additional length and complexity.';
        } else if (score >= 40) {
            securityTip.innerHTML = '<strong>Weak password.</strong> Consider using our password generator for better security.';
        } else {
            securityTip.innerHTML = '<strong>Very weak password.</strong> This could be cracked almost instantly. Generate a new password immediately.';
        }
    }
    
    // Update requirement indicators
    function updateRequirementIndicators(requirements) {
        for (const [key, element] of Object.entries(requirementElements)) {
            if (requirements[key]) {
                element.classList.add('valid');
                element.querySelector('i').className = 'fas fa-check-circle';
                element.querySelector('i').style.color = '#4CAF50';
            } else {
                element.classList.remove('valid');
                element.querySelector('i').className = 'fas fa-times-circle';
                element.querySelector('i').style.color = '#ff5555';
            }
        }
    }
    
    // Validate requirements in real-time
    function validateRequirements(password) {
        const requirements = {
            length: password.length >= 12,
            uppercase: /[A-Z]/.test(password),
            lowercase: /[a-z]/.test(password),
            numbers: /\d/.test(password),
            special: /[!@#$%^&*()_+\-=\[\]{};':"\\|,.<>\/?]/.test(password),
            unique: !/(.)\1{2,}/.test(password) && !/(123|abc|qwerty|password)/i.test(password)
        };
        
        updateRequirementIndicators(requirements);
    }
    
    // Generate and show password
    function generateAndShowPassword() {
        const password = generateStrongPassword();
        generatedPasswordInput.value = password;
        passwordModal.classList.add('active');
    }
    
    // Generate strong password
    function generateStrongPassword() {
        const lowercase = 'abcdefghijklmnopqrstuvwxyz';
        const uppercase = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
        const numbers = '0123456789';
        const symbols = '!@#$%^&*()_+-=[]{}|;:,.<>?';
        
        const allChars = lowercase + uppercase + numbers + symbols;
        
        // Ensure at least one of each type
        let password = '';
        password += lowercase[Math.floor(Math.random() * lowercase.length)];
        password += uppercase[Math.floor(Math.random() * uppercase.length)];
        password += numbers[Math.floor(Math.random() * numbers.length)];
        password += symbols[Math.floor(Math.random() * symbols.length)];
        
        // Fill the rest randomly
        for (let i = 4; i < 16; i++) {
            password += allChars[Math.floor(Math.random() * allChars.length)];
        }
        
        // Shuffle the password
        password = password.split('').sort(() => Math.random() - 0.5).join('');
        
        return password;
    }
    
    // Generate password suggestions
    function generatePasswordSuggestions() {
        suggestionsGrid.innerHTML = '';
        
        const suggestions = [];
        
        // Generate 6 suggestions
        for (let i = 0; i < 6; i++) {
            suggestions.push(generatePasswordSuggestion());
        }
        
        // Display suggestions
        suggestions.forEach(suggestion => {
            const div = document.createElement('div');
            div.className = 'suggestion-item';
            div.textContent = suggestion;
            div.addEventListener('click', () => {
                passwordInput.value = suggestion;
                analyzePassword();
            });
            suggestionsGrid.appendChild(div);
        });
    }
    
    // Generate password suggestion
    function generatePasswordSuggestion() {
        const patterns = [
            // Pattern 1: Word-based with separators
            () => {
                const words = ['Quantum', 'Digital', 'Secure', 'Cyber', 'Guardian', 'Vault', 'Neural', 'Crypto', 'Quantum', 'Fortress'];
                const separators = ['!', '@', '#', '$', '%', '&', '*'];
                const word1 = words[Math.floor(Math.random() * words.length)];
                const word2 = words[Math.floor(Math.random() * words.length)];
                const separator = separators[Math.floor(Math.random() * separators.length)];
                const number = Math.floor(Math.random() * 90) + 10;
                return `${word1}${separator}${word2}${number}`;
            },
            
            // Pattern 2: Random characters
            () => {
                const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!@#$%^&*';
                let result = '';
                for (let i = 0; i < 14; i++) {
                    result += chars.charAt(Math.floor(Math.random() * chars.length));
                }
                return result;
            },
            
            // Pattern 3: Memorable phrase
            () => {
                const adjectives = ['Purple', 'Dancing', 'Quantum', 'Silent', 'Electric', 'Golden', 'Mystic', 'Cosmic'];
                const nouns = ['Dragon', 'Phoenix', 'Tiger', 'Eagle', 'Wolf', 'Lion', 'Panther', 'Falcon'];
                const numbers = Math.floor(Math.random() * 900) + 100;
                const symbols = ['!', '@', '#', '$', '%', '^', '&', '*'];
                const symbol = symbols[Math.floor(Math.random() * symbols.length)];
                
                const adj = adjectives[Math.floor(Math.random() * adjectives.length)];
                const noun = nouns[Math.floor(Math.random() * nouns.length)];
                
                return `${adj}${noun}${numbers}${symbol}`;
            }
        ];
        
        const pattern = patterns[Math.floor(Math.random() * patterns.length)];
        return pattern();
    }
    
    // Copy generated password
    function copyGeneratedPassword() {
        generatedPasswordInput.select();
        document.execCommand('copy');
        
        // Visual feedback
        const originalText = copyGeneratedBtn.innerHTML;
        copyGeneratedBtn.innerHTML = '<i class="fas fa-check"></i> Copied!';
        copyGeneratedBtn.style.background = 'linear-gradient(135deg, #4CAF50, #45a049)';
        
        setTimeout(() => {
            copyGeneratedBtn.innerHTML = originalText;
            copyGeneratedBtn.style.background = 'linear-gradient(135deg, #40e0d0, #20b2aa)';
        }, 2000);
    }
    
    // Use generated password
    function useGeneratedPassword() {
        passwordInput.value = generatedPasswordInput.value;
        closeModal();
        analyzePassword();
    }
    
    // Close modal
    function closeModal() {
        passwordModal.classList.remove('active');
    }
    
    // Show error message
    function showError(message) {
        const errorDiv = document.createElement('div');
        errorDiv.className = 'error-message';
        errorDiv.innerHTML = `<i class="fas fa-exclamation-triangle"></i> ${message}`;
        errorDiv.style.cssText = `
            position: fixed;
            top: 20px;
            right: 20px;
            background: rgba(255, 85, 85, 0.9);
            color: white;
            padding: 15px 20px;
            border-radius: 10px;
            z-index: 1000;
            animation: slideIn 0.3s ease-out;
        `;
        
        document.body.appendChild(errorDiv);
        
        setTimeout(() => {
            errorDiv.style.animation = 'slideOut 0.3s ease-out';
            setTimeout(() => errorDiv.remove(), 300);
        }, 3000);
    }
    
    // Create particle effect
    function createParticles() {
        const container = document.getElementById('particles');
        const particleCount = 50;
        
        for (let i = 0; i < particleCount; i++) {
            const particle = document.createElement('div');
            particle.style.cssText = `
                position: absolute;
                width: ${Math.random() * 3 + 1}px;
                height: ${Math.random() * 3 + 1}px;
                background: rgba(64, 224, 208, ${Math.random() * 0.3 + 0.1});
                border-radius: 50%;
                top: ${Math.random() * 100}vh;
                left: ${Math.random() * 100}vw;
                animation: float ${Math.random() * 20 + 10}s linear infinite;
            `;
            
            // Add keyframes for animation
            const style = document.createElement('style');
            style.textContent = `
                @keyframes float {
                    0% { transform: translate(0, 0) rotate(0deg); }
                    25% { transform: translate(${Math.random() * 100 - 50}px, ${Math.random() * 100 - 50}px) rotate(90deg); }
                    50% { transform: translate(${Math.random() * 100 - 50}px, ${Math.random() * 100 - 50}px) rotate(180deg); }
                    75% { transform: translate(${Math.random() * 100 - 50}px, ${Math.random() * 100 - 50}px) rotate(270deg); }
                    100% { transform: translate(0, 0) rotate(360deg); }
                }
            `;
            document.head.appendChild(style);
            
            container.appendChild(particle);
        }
    }
    
    // Initialize particles
    createParticles();
});