FROM golang:1.23-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY go.sum ./
COPY cmd ./cmd
RUN go build -o /bricklayer-api ./cmd/api

FROM alpine:3.20
RUN apk add --no-cache ansible-core openssh-client
RUN addgroup -S bricklayer && adduser -S bricklayer -G bricklayer
USER bricklayer
COPY --from=build /bricklayer-api /usr/local/bin/bricklayer-api
EXPOSE 8080
ENTRYPOINT ["bricklayer-api"]
