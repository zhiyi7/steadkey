FROM alpine:3.24.3@sha256:be2656061b536c1883c4034790e21d0a09c5aaaf51968b89368a3c0371ea2c9a
RUN apk add --no-cache chromium nodejs font-noto
WORKDIR /test
RUN apk add --no-cache npm && npm install --ignore-scripts --no-audit --no-fund playwright-core@1.56.1
USER nobody
ENV HOME=/tmp
CMD ["sleep", "infinity"]
