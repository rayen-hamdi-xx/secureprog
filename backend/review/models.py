from django.db import models

class Repository(models.Model):
    """
    Represents the Git Project being monitored.
    """
    name = models.CharField(max_length=255)
    git_url = models.URLField(blank=True, null=True)
    owner = models.CharField(max_length=100, default="admin")
    created_at = models.DateTimeField(auto_now_add=True)
    
    def __str__(self):
        return self.name

class ScanRun(models.Model):
    """
    Represents a single 'Push' or 'Merge' event.
    """
    STATUS_CHOICES = [
        ('pending', 'Pending'),
        ('completed', 'Completed'),
        ('failed', 'Failed'),
        ('unsupported', 'Unsupported'),
    ]

    repository = models.ForeignKey(Repository, on_delete=models.CASCADE, related_name="scans")
    
    # 1. Git Identity
    commit_hash = models.CharField(max_length=40, help_text="Git Commit SHA")
    branch_name = models.CharField(max_length=100, default="main")
    triggered_by = models.CharField(max_length=100, help_text="User who pushed the code")
    
    # 2. Timing & Status
    timestamp = models.DateTimeField(auto_now_add=True)
    status = models.CharField(max_length=20, choices=STATUS_CHOICES, default='pending')
    
    # 3. Metrics (For Dashboard Graphs)
    total_vulnerabilities = models.IntegerField(default=0)
    critical_count = models.IntegerField(default=0)
    high_count = models.IntegerField(default=0) 
    medium_count = models.IntegerField(default=0)
    low_count = models.IntegerField(default=0)   
    
    # 4. Coverage Data
    lines_analyzed = models.IntegerField(default=0)
    files_analyzed = models.IntegerField(default=0)

    def calculate_scores(self):
            """Helper to update counts after scan finishes"""
            # Count findings based on severity, excluding False Positives
            valid_findings = self.findings.filter(is_false_positive=False)
            
            self.total_vulnerabilities = valid_findings.count()
            self.critical_count = valid_findings.filter(severity='CRITICAL').count()
            self.high_count = valid_findings.filter(severity='HIGH').count()
            self.medium_count = valid_findings.filter(severity='MEDIUM').count()
            self.low_count = valid_findings.filter(severity='LOW').count()
            self.save()

    def __str__(self):
        return f"{self.repository.name} - {self.branch_name} ({self.commit_hash[:7]})"

class Vulnerability(models.Model):
    """
    A single security flaw found by DeepSeek.
    """
    SEVERITY_CHOICES = [
        ('CRITICAL', 'Critical'),
        ('HIGH', 'High'),
        ('MEDIUM', 'Medium'),
        ('LOW', 'Low'),
    ]

    scan = models.ForeignKey(ScanRun, on_delete=models.CASCADE, related_name="findings")
    
    # 1. Location
    file_path = models.CharField(max_length=512)
    line_number = models.IntegerField()
    
    # 2. Security Analysis
    vuln_type = models.CharField(max_length=100) # e.g. "SQL Injection"
    severity = models.CharField(max_length=20, choices=SEVERITY_CHOICES)
    description = models.TextField() 
    
    # 3. Code Diff (The Visual Evidence for Monaco Editor)
    vulnerable_code = models.TextField()
    fixed_code = models.TextField()

    # 4. Accuracy Tracking (False Positive Rate)
    is_false_positive = models.BooleanField(default=False)

    def __str__(self):
        return f"{self.vuln_type} in {self.file_path}"