# Stage 1: Build stage
FROM python:3.14 AS conpot-builder

# Install required dependencies
RUN apt-get update && apt-get install -y \
    gcc \
    git \
    libffi-dev \
    libssl-dev \
    && rm -rf /var/lib/apt/lists/*

# Set working directory
WORKDIR /opt/conpot

# Copy the source code to the container
COPY . .

# Install uv and project dependencies
RUN pip3 install --no-cache-dir uv \
    && uv pip install --system --no-cache .

# Stage 2: Runtime stage
FROM python:3.14-slim

# Install runtime dependencies
RUN apt-get update && apt-get install -y \
    libffi-dev \
    libssl-dev \
    && rm -rf /var/lib/apt/lists/*

# Create non-root user
RUN adduser --disabled-password --gecos "" conpot

# Logs and uploads. Apart from /tmp these are the only paths Conpot writes to.
RUN mkdir -p /var/log/conpot /var/lib/conpot \
    && chown conpot:conpot /var/log/conpot /var/lib/conpot

# Set working directory and copy dependencies from build stage
WORKDIR /home/conpot
COPY --from=conpot-builder /usr/local/lib/python3.14/ /usr/local/lib/python3.14/
COPY --from=conpot-builder /usr/local/bin/ /usr/local/bin/

# Set permissions for non-root user
RUN chown -R conpot:conpot /home/conpot

# Switch to non-root user
USER conpot
ENV PATH=$PATH:/home/conpot/.local/bin
ENV USER=conpot

# Set the default command
# Uploads stay out of the installed package; this also applies to a custom CMD.
ENTRYPOINT ["python", "-m", "conpot", "--data_dir", "/var/lib/conpot/data"]
CMD ["--template", "default", "--logfile", "/var/log/conpot/conpot.log", "-f", "--temp_dir", "/tmp"]
