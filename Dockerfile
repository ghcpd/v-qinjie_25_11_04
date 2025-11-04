# Secrets Detection and Assessment Tool
# Containerized cybersecurity assessment environment

FROM python:3.11-slim

# Set labels for container metadata
LABEL maintainer="Cybersecurity Team"
LABEL description="Secrets Detection and Assessment Tool"
LABEL version="1.0.0"

# Set working directory
WORKDIR /app

# Install system dependencies
RUN apt-get update && apt-get install -y \
    git \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Copy requirements first for better caching
COPY requirements.txt .

# Install Python dependencies
RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir -r requirements.txt

# Copy application files
COPY . .

# Create directories for outputs
RUN mkdir -p /app/reports /app/redacted_files /app/test_results

# Set permissions
RUN chmod +x *.py
RUN chmod +x *.sh 2>/dev/null || true

# Create non-root user for security
RUN useradd -m -u 1000 assessor && \
    chown -R assessor:assessor /app
USER assessor

# Set environment variables
ENV PYTHONPATH=/app
ENV PYTHONUNBUFFERED=1

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD python -c "import secrets_detector; print('OK')" || exit 1

# Default command
CMD ["python", "secrets_detector.py"]

# Example usage:
# docker build -t secrets-assessment .
# docker run -v $(pwd):/app/target secrets-assessment python secrets_detector.py