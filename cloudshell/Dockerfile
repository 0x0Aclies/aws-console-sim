FROM python:3.13-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
      curl unzip jq less bash ca-certificates && \
    rm -rf /var/lib/apt/lists/* && \
    curl -sSL "https://awscli.amazonaws.com/awscli-exe-linux-x86_64.zip" -o /tmp/awscliv2.zip && \
    unzip -q /tmp/awscliv2.zip -d /tmp && \
    /tmp/aws/install && \
    rm -rf /tmp/aws /tmp/awscliv2.zip && \
    pip install --no-cache-dir boto3 && \
    useradd --create-home --shell /bin/bash cloudshell-user

USER cloudshell-user
WORKDIR /home/cloudshell-user

ENV AWS_CONFIG_FILE=/dev/null \
    AWS_SHARED_CREDENTIALS_FILE=/dev/null \
    AWS_ENDPOINT_URL=http://backend:8000 \
    AWS_ACCESS_KEY_ID=test \
    AWS_SECRET_ACCESS_KEY=test \
    AWS_DEFAULT_REGION=us-east-1 \
    AWS_PAGER=""

CMD ["sleep", "infinity"]
