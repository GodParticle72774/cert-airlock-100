FROM python:3.14-slim
RUN python -m pip install --no-cache-dir cert-airlock-100==1.0.0
USER 65534
CMD ["cert-airlock-100", "--transport", "http", "--host", "0.0.0.0", "--online"]
