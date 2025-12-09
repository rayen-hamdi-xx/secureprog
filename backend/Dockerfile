# Use Python 3.11 (Stable and compatible with DeepSeek tools)
FROM python:3.11-slim

# Prevent Python from writing .pyc files (keeps container clean)
ENV PYTHONDONTWRITEBYTECODE=1
ENV PYTHONUNBUFFERED=1

WORKDIR /app

# Install system dependencies required for Postgres (psycopg2)
RUN apt-get update && apt-get install -y \
    gcc \
    libpq-dev \
    && rm -rf /var/lib/apt/lists/*

# Install Python dependencies
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy the rest of the application code
COPY . .

# Expose the port Django runs on
EXPOSE 8000

# Default command (Docker Compose will actually override this, but it's good practice)
CMD ["python", "manage.py", "runserver", "0.0.0.0:8000"]