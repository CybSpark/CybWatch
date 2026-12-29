FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt && useradd --uid 10001 --create-home cybwatch && mkdir -p /app/data && chown cybwatch:cybwatch /app/data
COPY cybwatch.py native_policy.py ./
COPY web ./web
USER cybwatch
EXPOSE 8787
CMD ["python", "cybwatch.py", "--bind", "0.0.0.0", "--container-mode"]
