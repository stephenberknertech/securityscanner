FROM ubuntu:latest

ENV API_KEY=abcd1234efgh5678secret

RUN curl -sSL https://example.com/install.sh | sh
RUN chmod 777 /opt/app

EXPOSE 22 8080

CMD ["/opt/app/server"]
