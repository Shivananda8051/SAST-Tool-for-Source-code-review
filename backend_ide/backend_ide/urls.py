from django.contrib import admin
from django.urls import path
from analyzer.views import analyze_code_view  # assuming this is your view

urlpatterns = [
    path('admin/', admin.site.urls),
    path('api/analyze/', analyze_code_view),
    path('analyze/', analyze_code_view),  # Optional, if you want /analyze/ URL too
]
