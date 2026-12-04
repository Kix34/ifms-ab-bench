# SQLMap pinned from PyPI (the authors' official package), for the DAST transport experiment.
#   docker build -t ifms-sqlmap:1.10.10 -f security/tools/dast-transport/sqlmap.Dockerfile security/tools/dast-transport
FROM python:3.12-alpine
RUN pip install --no-cache-dir sqlmap==1.10.10 && adduser -D scanner
USER scanner
WORKDIR /work
ENTRYPOINT ["sqlmap"]
