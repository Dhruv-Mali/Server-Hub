FROM alpine:3.20

RUN apk add --no-cache \
      ansible \
      openssh-client \
      sshpass \
      python3 \
    && adduser -D -u 10001 runner

USER runner
WORKDIR /work
ENV ANSIBLE_HOST_KEY_CHECKING=False \
    ANSIBLE_LOCAL_TEMP=/tmp/.ansible \
    ANSIBLE_REMOTE_TEMP=/tmp/.ansible-remote
ENTRYPOINT ["ansible-playbook"]
