from django.urls import path
from .views import CICDScanView, ScanHistoryView, ScanDetailView, MarkFalsePositiveView

urlpatterns = [
    # 1. The Trigger 
    path('scan/upload/', CICDScanView.as_view(), name='scan-upload'),
    
    # 2. The Dashboard List
    path('scans/', ScanHistoryView.as_view(), name='scan-history'),
    
    # 3. The Details Page
    path('scans/<int:scan_id>/', ScanDetailView.as_view(), name='scan-detail'),
    
    # 4. The "Ignore This" Button
    path('vulnerability/<int:vuln_id>/', MarkFalsePositiveView.as_view(), name='vuln-flag'),
]