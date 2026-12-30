FROM python:3.12-slim
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
WORKDIR /lab
COPY generate_captures.py inspect_capture.py test_labs.py lab_model.py lab_server.py ./
COPY captures ./captures
COPY ui ./ui
COPY tests ./tests
RUN python test_labs.py && python -m unittest discover -s tests
USER 10001:10001
EXPOSE 8080
HEALTHCHECK --interval=15s --timeout=3s --start-period=5s CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/healthz',timeout=2).close()"
CMD ["python","lab_server.py","--host","0.0.0.0","--port","8080"]
