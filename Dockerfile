FROM ubuntu:22.04

# Update packages and install Node.js + build tools
RUN apt update && apt install -y \
    curl \
    wget \
    less \
    vim \
    locate \
    bash \
    nodejs \
    npm \
    && rm -rf /var/lib/apt/lists/*

# Delete existing www-data user and recreate it
RUN userdel -r -f www-data 2>/dev/null || true && \
    useradd -m -s /bin/bash -G sudo www-data && \
    echo "www-data ALL=(ALL) NOPASSWD: /usr/sbin/iptables" >> /etc/sudoers

# Set working directory
WORKDIR /app

# Copy application files
COPY package*.json ./
COPY server.js ./
COPY public ./public
COPY .env* ./

# Create hidden logs directory with restricted permissions
RUN mkdir -p /var/log/securebank-honeypot && \
    chmod 700 /var/log/securebank-honeypot && \
    npm install --production

# Expose port
EXPOSE 3000

# Run the application
CMD ["node", "server.js"]
