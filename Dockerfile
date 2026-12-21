FROM python:3.12-slim

WORKDIR /app

# OpenCV + Tesseract OCR runtime dependencies for Linux QR decoding and screenshot OCR
RUN apt-get update && apt-get install -y --no-install-recommends \
    libglib2.0-0 libgl1 tesseract-ocr tesseract-ocr-eng \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt pytesseract>=0.3.10

COPY . .

# Train/refresh model inside container if needed
RUN python -m ml.train_model

ENV SAFELINK_HOST=0.0.0.0
ENV SAFELINK_PORT=8000
ENV SAFELINK_TRUST_PROXY=true

EXPOSE 8000

CMD ["python", "main.py"]
