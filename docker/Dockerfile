FROM python:3.11-slim

RUN apt-get update -q \
    && apt-get install -y -q --no-install-recommends gcc libc6-dev \
    && rm -rf /var/lib/apt/lists/*

RUN pip install --no-cache-dir -q flask==3.0.3

RUN mkdir -p /opt/app/static/artifacts /opt/app/templates
COPY docker/memholder.c /opt/app/memholder.c
RUN gcc -O0 -g -o /opt/app/memholder /opt/app/memholder.c
COPY docker/core_writer.py /opt/app/core_writer.py
COPY docker/pcap_writer.py /opt/app/pcap_writer.py
COPY docker/app.py /opt/app/app.py
COPY docker/generate_artifacts.py /opt/app/generate_artifacts.py
COPY docker/generate_flags.py /opt/app/generate_flags.py
COPY docker/templates/ /opt/app/templates/
COPY docker/entrypoint.sh /opt/entrypoint.sh
RUN chmod +x /opt/entrypoint.sh

EXPOSE 5000

ENTRYPOINT ["/opt/entrypoint.sh"]
