import math
from rest_framework import serializers
import hashlib # <--- Add this import

from .models import Repository, ScanRun, Vulnerability

class RepositorySerializer(serializers.ModelSerializer):
    class Meta:
        model = Repository
        fields = ['id', 'name', 'git_url', 'owner', 'created_at']

class VulnerabilitySerializer(serializers.ModelSerializer):
    class Meta:
        model = Vulnerability
        fields = '__all__'
        

class ScanRunSerializer(serializers.ModelSerializer):
    repository = RepositorySerializer(read_only=True)
    findings_count = serializers.SerializerMethodField()
    avatar_url = serializers.SerializerMethodField()
    security_score = serializers.SerializerMethodField() # <--- NEW CALCULATED FIELD

    class Meta:
        model = ScanRun
        fields = [
            'id', 'repository', 'commit_hash', 'branch_name', 
            'status', 'timestamp', 'total_vulnerabilities', 
            'critical_count', 'high_count', 'medium_count', 'low_count', # Ensure these exist in model or use findings
            'findings_count', 'triggered_by', 'avatar_url', "files_analyzed", "lines_analyzed",
            'security_score' # <--- Add to output
        ]

    def get_findings_count(self, obj):
        #filter out false positives
        
        return obj.findings.count()

    def get_avatar_url(self, obj):
        """
        Constructs the GitHub avatar URL using the login name stored in triggered_by.
        Assumes obj.triggered_by contains the GitHub username (github.actor).
        """
        # 1. Get the username and clean it up
        user_login = obj.triggered_by.lower().strip() if obj.triggered_by else None

        # 2. Handle known users (e.g., CI systems or 'unknown')
        if user_login == "unknown" or not user_login:
            # Provide a default image for unknown or generic users
            return "https://www.gravatar.com/avatar/?d=retro&s=200"

        # 3. Construct the GitHub avatar URL directly
        # This format is reliable for users and automatically redirects to the correct
        # avatars.githubusercontent.com link with the requested size.
        # Note: Using size=200 matches your Gravatar's requested size.
        return f"https://github.com/{user_login}.png?size=200"

   # Define the constants/weights for the exponential model
    WEIGHTS = {
        'critical': 1.0,
        'high': 0.4,
        'medium': 0.15,
        'low': 0.05,
    }

    # Decay constant (controls sensitivity: lower = slower decay)
    DECAY_CONSTANT = 0.2

    def get_security_score(self, obj):
        """
        Calculates a 0-100 Security Score using an Exponential Decay Model.
        """
        critical = obj.critical_count
        high = obj.high_count
        medium = obj.medium_count
        low = obj.low_count
        
        # 1. Calculate the Total Weighted Risk (R_sum)
        R_sum = (critical * self.WEIGHTS['critical']) + \
                (high * self.WEIGHTS['high']) + \
                (medium * self.WEIGHTS['medium']) + \
                (low * self.WEIGHTS['low'])
        
        # 2. Apply Exponential Decay Formula: S = 100 * e^(-lambda * R_sum)
        # The score naturally approaches, but rarely reaches, zero.
        
        # math.exp calculates e raised to the power of the argument
        final_score = 100 * math.exp(-self.DECAY_CONSTANT * R_sum)
        
        # We round the score to two decimal places for presentation
        return round(final_score, 2)

class RepositorySerializer(serializers.ModelSerializer):
    class Meta:
        model = Repository
        fields = '__all__'