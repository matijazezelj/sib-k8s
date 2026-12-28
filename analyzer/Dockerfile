# SIB-K8s Analyzer
FROM python:3.12-slim

WORKDIR /app

# Install dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy source code, including full Gitleaks/OSV-SCALIBR LICENSE and NOTICE
# copies under src/third_party (verified by test_distribution_notices).
COPY src/ ./src/

# Create non-root user
RUN useradd -r -u 1000 analyzer && \
    chown -R analyzer:analyzer /app
USER analyzer

# Expose port
EXPOSE 8080

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://localhost:8080/live')"

# Run the application
CMD ["python", "-m", "uvicorn", "src.main:app", "--host", "0.0.0.0", "--port", "8080"]
