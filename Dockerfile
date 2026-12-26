FROM python:3.12-slim
WORKDIR /app
ENV PYTHONUNBUFFERED=1
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app app
COPY queries queries
RUN useradd --uid 10001 monitor && mkdir output && chown monitor output
USER monitor
CMD ["python", "-m", "app.worker"]
