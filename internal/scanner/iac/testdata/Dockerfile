FROM golang:1.27 AS build
RUN go build -o /app .

FROM ubuntu
ENV API_KEY=abc123 PATH=/usr/bin
ARG DB_PASSWORD
ADD https://example.com/tool.tar.gz /tmp/
RUN curl -fsSL https://get.example.com | sh
RUN sudo apt-get install -y curl
EXPOSE 22 8080
COPY --from=build /app /app
