FROM ubuntu:24.04
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y openssh-server ca-certificates curl && rm -rf /var/lib/apt/lists/*
RUN useradd -m -s /bin/bash testuser && mkdir -p /run/sshd /home/testuser/.ssh && chown -R testuser:testuser /home/testuser/.ssh
RUN echo 'testuser:testpassword' | chpasswd
COPY entrypoint.sh /entrypoint.sh
RUN chmod 755 /entrypoint.sh
EXPOSE 22
ENTRYPOINT ["/entrypoint.sh"]
