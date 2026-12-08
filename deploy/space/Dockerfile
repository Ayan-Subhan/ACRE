# The ACRE live detector as a Hugging Face Space (Docker SDK).
# The build context is made by deploy/space/assemble.sh: the code the server needs, the built
# client, and this file. The models and test-case inputs come from the demo bundle release,
# checked against its sha256.
FROM python:3.10-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends libgomp1 curl ca-certificates \
 && rm -rf /var/lib/apt/lists/*
RUN useradd -m -u 1000 user

WORKDIR /app
COPY acre/web/requirements-models.txt acre/web/requirements-server.txt /tmp/
# two runs on purpose: see requirements-server.txt
RUN pip install --no-cache-dir -r /tmp/requirements-models.txt \
 && pip install --no-cache-dir -r /tmp/requirements-server.txt

ARG BUNDLE_URL=https://github.com/Ayan-Subhan/ACRE/releases/download/demo-bundle-v1/demo-bundle.tar.gz
ARG BUNDLE_SHA256=59f77099928abc680254d0a00d74439b8df7673812768bf3345fe407a5d3ac11
RUN curl -fsSL "$BUNDLE_URL" -o /tmp/bundle.tar.gz \
 && echo "$BUNDLE_SHA256  /tmp/bundle.tar.gz" | sha256sum -c - \
 && tar -xzf /tmp/bundle.tar.gz -C /app \
 && rm /tmp/bundle.tar.gz

COPY . /app
RUN chown -R user:user /app
USER user

ENV PYTHONUNBUFFERED=1 TF_CPP_MIN_LOG_LEVEL=2 ACRE_TICK=1
WORKDIR /app/acre
EXPOSE 7860
CMD ["python", "-m", "uvicorn", "web.server.app:app", "--host", "0.0.0.0", "--port", "7860"]
