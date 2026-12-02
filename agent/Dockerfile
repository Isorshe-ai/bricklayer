FROM golang:1.23-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY cmd ./cmd
RUN go build -o /bricklayer-agent ./cmd/bricklayer-agent

FROM alpine:3.20
COPY --from=build /bricklayer-agent /usr/local/bin/bricklayer-agent
ENTRYPOINT ["bricklayer-agent"]
