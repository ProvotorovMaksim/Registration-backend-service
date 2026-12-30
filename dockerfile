FROM python:3.12-slim
WORKDIR /app
COPY requirements-v4.txt .
RUN pip install --no-cache-dir -r requirements-v4.txt
COPY accounts.py identity_api.py identity_keys.py main.py entry.sh ./
ENTRYPOINT ["/bin/sh", "/app/entry.sh"]
