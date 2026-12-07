FROM rockylinux:9
RUN dnf -y install openssh-server passwd && dnf clean all
RUN useradd -m -s /bin/bash testuser && mkdir -p /run/sshd /home/testuser/.ssh && chown -R testuser:testuser /home/testuser/.ssh
RUN echo 'testpassword' | passwd --stdin testuser
COPY entrypoint.sh /entrypoint.sh
RUN chmod 755 /entrypoint.sh
EXPOSE 22
ENTRYPOINT ["/entrypoint.sh"]
