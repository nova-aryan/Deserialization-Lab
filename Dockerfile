FROM python:3.11-slim
WORKDIR /app
COPY web/requirements.txt /app/web/requirements.txt
RUN pip install --no-cache-dir -r web/requirements.txt
COPY web /app/web
COPY start.sh /app/start.sh
RUN chmod +x /app/start.sh
EXPOSE 5000
CMD ["/app/start.sh"]
