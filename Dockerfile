FROM golang:1.23-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY . .
RUN CGO_ENABLED=0 go build -o /echo ./cmd/echo
FROM gcr.io/distroless/static-debian12
COPY --from=build /echo /echo
EXPOSE 3798
ENTRYPOINT ["/echo"]
