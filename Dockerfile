FROM debian:bookworm-slim

WORKDIR /app

COPY dist/zaka-rust-web /app/zaka-rust-web
RUN chmod +x /app/zaka-rust-web && mkdir -p /data

ENV PORT=8080
ENV DATA_DIR=/data

EXPOSE 8080

CMD ["/app/zaka-rust-web"]
