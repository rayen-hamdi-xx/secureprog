import sys
import zipfile
import tarfile
from rest_framework.views import APIView
from rest_framework.response import Response
from rest_framework.parsers import MultiPartParser
from rest_framework import status
from django.shortcuts import get_object_or_404

from .models import Repository, ScanRun, Vulnerability
from .serializers import RepositorySerializer, ScanRunSerializer, VulnerabilitySerializer
from .utils import analyze_code_with_ollama

class CICDScanView(APIView):
    """
    The Main Entry Point. 
    Receives code (Zip or Tar) from GitHub Actions or Web UI.
    """
    parser_classes = [MultiPartParser]

    def post(self, request):
        print("🚀 DEBUG: Scan Endpoint Hit!", flush=True)

        try:
            # 1. Extract Metadata
            repo_name = request.data.get('repo_name', 'Unknown Repo')
            repo_url = request.data.get('repo_url', '')
            owner = request.data.get('owner', 'admin')
            commit_hash = request.data.get('commit_hash', 'latest')
            branch = request.data.get('branch', 'main')
            triggered_by = request.data.get('triggered_by', 'Unknown User')
            file_obj = request.FILES['file']

            # 2. Get or Create Repo
            repo, _ = Repository.objects.get_or_create(name=repo_name , git_url=repo_url, owner=owner )
            
            # 3. Create Scan Record
            scan_run = ScanRun.objects.create(
                repository=repo,
                commit_hash=commit_hash,
                branch_name=branch,
                triggered_by=triggered_by,
                status='pending'
            )

            files_to_scan = {}

            # 4. Extract Files
            if file_obj.name.endswith('.tar.gz'):
                with tarfile.open(fileobj=file_obj, mode="r:gz") as tar:
                    for member in tar.getmembers():
                        if member.isfile() and member.name.endswith(('.py', '.js', '.java')):
                            f = tar.extractfile(member)
                            if f:
                                files_to_scan[member.name] = f.read().decode('utf-8', errors='ignore')
            else:
                with zipfile.ZipFile(file_obj) as z:
                    for filename in z.namelist():
                        if filename.endswith(('.py', '.js', '.java')):
                            with z.open(filename) as f:
                                files_to_scan[filename] = f.read().decode('utf-8', errors='ignore')

            # Check if empty
            if not files_to_scan:
                scan_run.status = 'failed'
                scan_run.save()
                return Response({"message": "No supported files found."}, status=status.HTTP_400_BAD_REQUEST)

            # --- NEW METRIC CALCULATION START ---
            total_files = len(files_to_scan)
            total_lines = sum(len(content.splitlines()) for content in files_to_scan.values())
            
            print(f"📊 Metrics: {total_files} files, {total_lines} lines detected.", flush=True)
            
            scan_run.files_analyzed = total_files
            scan_run.lines_analyzed = total_lines
            scan_run.status = 'loading'
            scan_run.save()
            # --- NEW METRIC CALCULATION END ---

            # 5. Run AI Analysis
            for filename, code_content in files_to_scan.items():
                print(f"🤖 Analyzing {filename}...", flush=True)
                
                analysis_result = analyze_code_with_ollama(code_content, filename)
                
                for issue in analysis_result.get('issues', []):
                    Vulnerability.objects.create(
                        scan=scan_run,
                        file_path=filename,
                        line_number=issue.get('line_number', 0),
                        vuln_type=issue.get('vuln_type', 'Unknown'),
                        severity=issue.get('severity', 'MEDIUM').upper(),
                        description=issue.get('description', ''),
                        vulnerable_code=code_content, 
                        fixed_code=issue.get('fixed_code', '')
                    )

            # 6. Finalize
            scan_run.status = 'completed'
            scan_run.calculate_scores()
            scan_run.save()
            
            return Response(ScanRunSerializer(scan_run).data, status=status.HTTP_201_CREATED)

        except Exception as e:
            print(f"🔥 ERROR: {str(e)}", flush=True)
            if 'scan_run' in locals():
                scan_run.status = 'failed'
                scan_run.save()
            return Response({"error": str(e)}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)

# ... (Keep ScanHistoryView, ScanDetailView, MarkFalsePositiveView as they are) ...
class ScanHistoryView(APIView):
    def get(self, request):
        # Return all scans
        scans = ScanRun.objects.all().order_by('-timestamp')
        # return create a list of unique repos for filter options
        # repos are built from scanr runs and their related repository
        # 2. Fetch all unique Repositories that have at least one scan associated with them
        repos = Repository.objects.filter(scans__in=scans).distinct()
        
        # 3. Serialize both datasets
        scans_data = ScanRunSerializer(scans, many=True).data
        repos_data = RepositorySerializer(repos, many=True).data
        
        # 4. Return a structured dictionary containing both lists
        return Response({
            "scans": scans_data,
            "filter_options": {
                "repositories": repos_data
            }
        })

class ScanDetailView(APIView):
    def get(self, request, scan_id):
        scan = get_object_or_404(ScanRun, id=scan_id)
        findings = Vulnerability.objects.filter(scan=scan)
        repo = scan.repository
        return Response({
            "repository": RepositorySerializer(repo).data,
            "scan": ScanRunSerializer(scan).data,
            "findings": VulnerabilitySerializer(findings, many=True).data
        })

class MarkFalsePositiveView(APIView):
    """
    Allows the user to toggle "False Positive" on a vulnerability
    and immediately recalculates the parent scan's scores.
    """
    def patch(self, request, vuln_id):
        vuln = get_object_or_404(Vulnerability, id=vuln_id)
        
        # 1. Store the reference to the parent ScanRun
        scan_run = vuln.scan 

        # 2. Toggle the flag on the Vulnerability object
        vuln.is_false_positive = not vuln.is_false_positive
        vuln.save()
        
        # 3. CRUCIAL STEP: Recalculate and save the metrics on the parent ScanRun
        # This will query the database, count only is_false_positive=False findings,
        # and update the critical_count, total_vulnerabilities, etc., fields.
        scan_run.calculate_scores()
        # Note: calculate_scores() already calls scan_run.save() internally.

        # 4. Respond with the updated status
        return Response({
            "status": "success", 
            "vuln_id": vuln.id, 
            "is_false_positive": vuln.is_false_positive
        })